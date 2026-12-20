//go:build windows

package store

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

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
	Status              string  `json:"status"`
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

func CheckDiskHealth(targetPath string, policy StoragePolicy) DiskHealth {
	maxBudget := policy.MaxDataBudgetMiB * 1024 * 1024
	minReserve := uint64(policy.MinFreeReserveMiB) * 1024 * 1024
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return DiskHealth{Path: targetPath, Mounted: false, Status: "unmounted", Message: fmt.Sprintf("路径解析失败: %v", err)}
	}
	dir := filepath.Dir(abs)
	vol := filepath.VolumeName(dir)
	if vol != "" {
		volRoot := vol + `\`
		if _, err := os.Stat(volRoot); err != nil {
			return DiskHealth{Path: dir, MountPoint: volRoot, Mounted: false, Status: "unmounted", Message: fmt.Sprintf("目标卷 %s 未挂载或不可访问，已停止写入", volRoot)}
		}
	}
	checkDir := dir
	if _, err := os.Stat(checkDir); err != nil {
		if vol != "" {
			checkDir = vol + `\`
		} else {
			return DiskHealth{Path: dir, Mounted: false, Status: "unmounted", Message: fmt.Sprintf("目录不可访问: %v", err)}
		}
	}
	ptr, err := windows.UTF16PtrFromString(checkDir)
	if err != nil {
		return DiskHealth{Path: dir, Mounted: false, Status: "unmounted", Message: fmt.Sprintf("路径编码失败: %v", err)}
	}
	var freeAvail, totalBytes, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(ptr, &freeAvail, &totalBytes, &totalFree); err != nil {
		return DiskHealth{Path: dir, Mounted: false, Status: "unmounted", Message: fmt.Sprintf("磁盘空间检查失败（可能未挂载）: %v", err)}
	}
	if totalBytes == 0 {
		return DiskHealth{Path: dir, Mounted: false, Status: "unmounted", Message: "目标卷容量为 0，已停止写入"}
	}
	freePct := (float64(freeAvail) / float64(totalBytes)) * 100.0
	dataBytes := calcDirSizeWin(dir)
	h := DiskHealth{
		Path:                dir,
		MountPoint:          vol + `\`,
		MountDevice:         vol,
		FSType:              "NTFS",
		Mounted:             true,
		ReadWrite:           true,
		DistinctFromRoot:    true,
		FreeBytes:           freeAvail,
		TotalBytes:          totalBytes,
		FreePct:             freePct,
		DataDirBytes:        dataBytes,
		MaxDataBudgetBytes:  maxBudget,
		MinFreeReserveBytes: minReserve,
	}
	switch {
	case minReserve > 0 && freeAvail < minReserve:
		h.Status = "stopped"
		h.Message = fmt.Sprintf("卷剩余 %.2f GiB 低于预留底线 %.2f GiB，已停止写入", float64(freeAvail)/(1024*1024*1024), float64(minReserve)/(1024*1024*1024))
	case maxBudget > 0 && dataBytes >= maxBudget:
		h.Status = "budget_exceeded"
		h.Message = fmt.Sprintf("数据目录占用 %.1f MiB 达到上限 %d MiB，已停止写入", float64(dataBytes)/(1024*1024), policy.MaxDataBudgetMiB)
	case policy.StopFreePct > 0 && freePct < policy.StopFreePct:
		h.Status = "stopped"
		h.Message = fmt.Sprintf("剩余空间 %.1f%% 低于停写门槛 %.1f%%，已停止写入", freePct, policy.StopFreePct)
	case policy.WarnFreePct > 0 && freePct < policy.WarnFreePct:
		h.Status = "warn"
		h.Message = fmt.Sprintf("剩余空间 %.1f%% 低于预警门槛 %.1f%%", freePct, policy.WarnFreePct)
	default:
		h.Status = "ok"
		h.Message = fmt.Sprintf("存储正常：%s 剩余 %.2f GiB (%.1f%%)，数据目录 %.2f / %d MiB", h.MountPoint, float64(freeAvail)/(1024*1024*1024), freePct, float64(dataBytes)/(1024*1024), policy.MaxDataBudgetMiB)
	}
	return h
}

func calcDirSizeWin(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && info != nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}
