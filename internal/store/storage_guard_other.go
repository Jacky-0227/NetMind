//go:build !windows && !linux

package store

import (
	"fmt"
	"os"
	"path/filepath"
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
	dir := filepath.Dir(targetPath)
	if _, err := os.Stat(dir); err != nil {
		return DiskHealth{Path: dir, Mounted: false, Status: "unmounted", Message: fmt.Sprintf("目录不可访问: %v", err)}
	}
	return DiskHealth{Path: dir, Mounted: true, ReadWrite: true, DistinctFromRoot: true, FreePct: 100, Status: "ok", Message: "存储目录可访问"}
}
