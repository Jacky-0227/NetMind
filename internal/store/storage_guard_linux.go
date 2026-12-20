//go:build linux

package store

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// DiskHealth describes mount identity, read-write verification, data directory budget (<=512 MiB),
// and free space reserve (>=2 GiB) per NetMind-R4S-standalone.md Section 4.
type DiskHealth struct {
	Path                string  `json:"path"`
	MountPoint          string  `json:"mount_point,omitempty"`
	MountDevice         string  `json:"mount_device,omitempty"`
	FSType              string  `json:"fs_type,omitempty"`
	Mounted             bool    `json:"mounted"`
	ReadWrite           bool    `json:"read_write"`
	DistinctFromRoot    bool    `json:"distinct_from_root"`
	FreeBytes           uint64  `json:"free_bytes"`
	TotalBytes          uint64  `json:"total_bytes"`
	FreePct             float64 `json:"free_pct"`
	DataDirBytes        int64   `json:"data_dir_bytes"`
	MaxDataBudgetBytes  int64   `json:"max_data_budget_bytes"`
	MinFreeReserveBytes uint64  `json:"min_free_reserve_bytes"`
	Status              string  `json:"status"` // "ok", "warn", "budget_exceeded", "stopped", "unmounted", "readonly"
	Message             string  `json:"message"`
}

type StoragePolicy struct {
	ExpectedMountPoint  string
	ExpectedMountDevice string
	RequireDistinctDev  bool
	MaxDataBudgetMiB    int64
	MinFreeReserveMiB   int64
	WarnFreePct         float64
	StopFreePct         float64
}

type mountEntry struct {
	Device     string
	MountPoint string
	FSType     string
	Options    string
}

func CheckDiskHealth(targetPath string, policy StoragePolicy) DiskHealth {
	maxBudget := policy.MaxDataBudgetMiB * 1024 * 1024
	minReserve := uint64(policy.MinFreeReserveMiB) * 1024 * 1024
	h := DiskHealth{
		Path:                filepath.Dir(targetPath),
		MaxDataBudgetBytes:  maxBudget,
		MinFreeReserveBytes: minReserve,
	}

	mountCheckDir := policy.ExpectedMountPoint
	if mountCheckDir == "" {
		mountCheckDir = filepath.Dir(targetPath)
	}
	h.MountPoint = mountCheckDir

	// 1. Verify expected mountpoint exists and is NOT the root overlay (distinct st_dev).
	rootSt, errRoot := statUnix("/")
	mntSt, errMnt := statUnix(mountCheckDir)
	if errMnt != nil {
		h.Status = "unmounted"
		h.Message = fmt.Sprintf("挂载点 %s 不可访问，禁止回写根分区: %v", mountCheckDir, errMnt)
		return h
	}
	if errRoot == nil {
		h.DistinctFromRoot = mntSt.Dev != rootSt.Dev
	}
	if policy.RequireDistinctDev && !h.DistinctFromRoot {
		h.Status = "unmounted"
		h.Message = fmt.Sprintf("%s 与根分区设备号相同（未独立挂载），禁止写入系统 overlay", mountCheckDir)
		return h
	}

	// 2. Verify mount table (/proc/mounts) for read-write flag and optional expected device.
	if m, ok := findLongestMount(mountCheckDir); ok {
		h.MountPoint = m.MountPoint
		h.MountDevice = m.Device
		h.FSType = m.FSType
		h.ReadWrite = hasMountOption(m.Options, "rw") && !hasMountOption(m.Options, "ro")
		if policy.ExpectedMountPoint != "" && filepath.Clean(m.MountPoint) != filepath.Clean(policy.ExpectedMountPoint) {
			h.Status = "unmounted"
			h.Message = fmt.Sprintf("路径 %s 落在挂载点 %s（非预期 %s），已停写保护根分区", targetPath, m.MountPoint, policy.ExpectedMountPoint)
			return h
		}
		if policy.ExpectedMountDevice != "" && m.Device != policy.ExpectedMountDevice {
			h.Status = "unmounted"
			h.Message = fmt.Sprintf("挂载设备为 %s（非预期 %s），停止写入", m.Device, policy.ExpectedMountDevice)
			return h
		}
		if !h.ReadWrite {
			h.Mounted = true
			h.Status = "readonly"
			h.Message = fmt.Sprintf("挂载点 %s 当前为只读（%s），保持内存监测并停止落盘", m.MountPoint, m.Options)
			return h
		}
	} else {
		if policy.ExpectedMountPoint != "" || policy.ExpectedMountDevice != "" || policy.RequireDistinctDev {
			h.Status = "unmounted"
			h.Message = "无法确认挂载信息，已停写"
			return h
		}
		h.ReadWrite = true
	}

	// 3. Statfs free space check (>= 2 GiB reserve & percentage guard).
	var sf syscall.Statfs_t
	if err := syscall.Statfs(mountCheckDir, &sf); err != nil {
		h.Status = "unmounted"
		h.Message = fmt.Sprintf("statfs(%s) 失败: %v", mountCheckDir, err)
		return h
	}
	if sf.Blocks == 0 {
		h.Status = "unmounted"
		h.Message = "挂载点总容量为 0，停止写入"
		return h
	}
	bsize := uint64(sf.Bsize)
	h.Mounted = true
	h.FreeBytes = sf.Bavail * bsize
	h.TotalBytes = sf.Blocks * bsize
	h.FreePct = (float64(h.FreeBytes) / float64(h.TotalBytes)) * 100.0
	h.DataDirBytes = calcDirSize(filepath.Dir(targetPath))

	switch {
	case minReserve > 0 && h.FreeBytes < minReserve:
		h.Status = "stopped"
		h.Message = fmt.Sprintf("分区剩余 %.2f GiB 低于同盘保留底线 %.2f GiB（保护 OpenClash），已停止落盘", float64(h.FreeBytes)/(1024*1024*1024), float64(minReserve)/(1024*1024*1024))
	case maxBudget > 0 && h.DataDirBytes >= maxBudget:
		h.Status = "budget_exceeded"
		h.Message = fmt.Sprintf("NetMind 数据目录占用 %.1f MiB 达到预算上限 %d MiB，需清理或暂停落盘", float64(h.DataDirBytes)/(1024*1024), policy.MaxDataBudgetMiB)
	case policy.StopFreePct > 0 && h.FreePct < policy.StopFreePct:
		h.Status = "stopped"
		h.Message = fmt.Sprintf("分区剩余 %.1f%% 低于停写阈值 %.1f%%，已停止落盘", h.FreePct, policy.StopFreePct)
	case policy.WarnFreePct > 0 && h.FreePct < policy.WarnFreePct:
		h.Status = "warn"
		h.Message = fmt.Sprintf("分区剩余 %.1f%% 低于预警阈值 %.1f%%", h.FreePct, policy.WarnFreePct)
	default:
		h.Status = "ok"
		h.Message = fmt.Sprintf("存储正常：%s (%s) 剩余 %.2f GiB，NetMind 目录 %.2f / %d MiB", h.MountPoint, h.MountDevice, float64(h.FreeBytes)/(1024*1024*1024), float64(h.DataDirBytes)/(1024*1024), policy.MaxDataBudgetMiB)
	}
	return h
}

func statUnix(path string) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	err := syscall.Stat(path, &st)
	return st, err
}

func findLongestMount(target string) (mountEntry, bool) {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return mountEntry{}, false
	}
	defer f.Close()
	cleanTarget := filepath.Clean(target)
	var best mountEntry
	bestLen := -1
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		mp := filepath.Clean(fields[1])
		if cleanTarget == mp || (mp == "/" && strings.HasPrefix(cleanTarget, "/")) || strings.HasPrefix(cleanTarget, mp+"/") {
			if len(mp) > bestLen {
				bestLen = len(mp)
				best = mountEntry{
					Device:     fields[0],
					MountPoint: mp,
					FSType:     fields[2],
					Options:    fields[3],
				}
			}
		}
	}
	return best, bestLen >= 0
}

func hasMountOption(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if strings.TrimSpace(o) == want {
			return true
		}
	}
	return false
}

func calcDirSize(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}
