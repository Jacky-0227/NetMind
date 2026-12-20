package metrics

import (
	"fmt"
	"sync"
)

// ClockStatus tracks whether the R4S wall clock is safe for writing dated history
// and resetting daily/monthly AI budgets (Standalone Plan Section 4).
type ClockStatus struct {
	Synced          bool   `json:"synced"`
	NowUTC          int64  `json:"now_utc"`
	MinFloorUTC     int64  `json:"min_floor_utc"`
	MaxPersistedUTC int64  `json:"max_persisted_utc"`
	Reason          string `json:"reason"`
}

type ClockGuard struct {
	mu              sync.RWMutex
	minFloorUTC     int64
	maxPersistedUTC int64
	lastStatus      ClockStatus
}

func NewClockGuard(minFloorUTC, maxPersistedUTC int64) *ClockGuard {
	if minFloorUTC <= 0 {
		minFloorUTC = 1767225600 // 2026-01-01T00:00:00Z
	}
	return &ClockGuard{
		minFloorUTC:     minFloorUTC,
		maxPersistedUTC: maxPersistedUTC,
	}
}

func (g *ClockGuard) UpdatePersistedFloor(ts int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if ts > g.maxPersistedUTC {
		g.maxPersistedUTC = ts
	}
}

// Check evaluates whether nowUTC is plausibly synchronized.
// Before sync: rates still run from monotonic uptime_s, while DB history writes and AI budget resets are paused.
func (g *ClockGuard) Check(nowUTC int64) ClockStatus {
	g.mu.Lock()
	defer g.mu.Unlock()

	st := ClockStatus{
		NowUTC:          nowUTC,
		MinFloorUTC:     g.minFloorUTC,
		MaxPersistedUTC: g.maxPersistedUTC,
	}
	switch {
	case nowUTC < g.minFloorUTC:
		st.Synced = false
		st.Reason = fmt.Sprintf("系统时钟 (%d) 早于基准下限，等待 NTP 对时；暂仅用 uptime 算实时速率，不写历史、不重置预算", nowUTC)
	case g.maxPersistedUTC > 0 && nowUTC+300 < g.maxPersistedUTC:
		st.Synced = false
		st.Reason = fmt.Sprintf("系统时钟 (%d) 落后于已落盘最新时间 (%d)，疑似未完成 NTP 对时，暂停写历史与付费重置", nowUTC, g.maxPersistedUTC)
	default:
		st.Synced = true
		st.Reason = "系统时钟正常"
	}
	g.lastStatus = st
	return st
}

func (g *ClockGuard) Last() ClockStatus {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.lastStatus
}
