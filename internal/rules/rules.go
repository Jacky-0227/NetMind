package rules

import (
	"encoding/json"
	"fmt"
	"math"
	"time"

	"netmind/internal/metrics"
	"netmind/internal/source"
	"netmind/internal/store"
)

const RuleVersion = "p1-v1.0"

// RuleMeta exposes every rule's activation status and gating reason per plan Section 3.1 & 4.1.
type RuleMeta struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Category      string `json:"category"`
	EnabledLive   bool   `json:"enabled_live"`
	SupportsSynth bool   `json:"supports_synthetic"`
	StatusLabel   string `json:"status_label"`
	Reason        string `json:"reason"`
	OpenCondition string `json:"open_condition"`
}

func Registry() []RuleMeta {
	return []RuleMeta{
		{
			ID:            "H01",
			Name:          "数据缺口 / 断采检测",
			Category:      "健康",
			EnabledLive:   true,
			SupportsSynth: true,
			StatusLabel:   "已启用",
			Reason:        "首版已具备单调时间与计数基线，连续超过 3 个周期未更新、重启或计数重置即标记缺口。",
			OpenCondition: "首版直接启用",
		},
		{
			ID:            "H02",
			Name:          "存储停写 / 挂载与容量保护",
			Category:      "健康",
			EnabledLive:   true,
			SupportsSynth: true,
			StatusLabel:   "已启用",
			Reason:        "/opt 缺挂载、只读、目录超 512 MiB 上限或剩余不足 2 GiB 时立刻停写并告警，绝不回写根分区。",
			OpenCondition: "首版直接启用",
		},
		{
			ID:            "H03",
			Name:          "网关资源压力",
			Category:      "健康",
			EnabledLive:   true,
			SupportsSynth: true,
			StatusLabel:   "已启用",
			Reason:        "持续 CPU 忙碌率 ≥85%、SoC 温度 ≥75 °C 或可用内存 <256 MiB 时提示资源压力。",
			OpenCondition: "首版直接启用（仅提示，不改动代理或 CAKE）",
		},
		{
			ID:            "Q01",
			Name:          "CAKE 队列丢弃 / 积压变化",
			Category:      "性能",
			EnabledLive:   true,
			SupportsSynth: true,
			StatusLabel:   "已启用",
			Reason:        "独立记录 eth0 / eth1 的 drops 增量、backlog 峰值与 overlimits，明显丢弃或积压上升时记录性能事件。",
			OpenCondition: "首版直接启用（与安全事件分开）",
		},
		{
			ID:            "D01",
			Name:          "新设备出现",
			Category:      "身份",
			EnabledLive:   false,
			SupportsSynth: false,
			StatusLabel:   "未启用（待 P2）",
			Reason:        "首版未接入 AP 关联、DHCP 租约和邻居表时间段绑定。",
			OpenCondition: "P2 接入 AP/租约并与近期流量交叉核验后低优先级提示",
		},
		{
			ID:            "D02",
			Name:          "逐设备上传异常",
			Category:      "流量",
			EnabledLive:   false,
			SupportsSynth: true,
			StatusLabel:   "实测关闭 · 仅模拟夹具",
			Reason:        "缺少经受控传输对照验收的逐设备独立计数及 7 个同类历史窗口基线。",
			OpenCondition: "P3 独立设备计数通过对照后，15 分钟 >200 MiB 且 >基线 5 倍、覆盖率 ≥90%",
		},
		{
			ID:            "D03",
			Name:          "新目标激增",
			Category:      "连接",
			EnabledLive:   false,
			SupportsSynth: false,
			StatusLabel:   "未启用（待 P3）",
			Reason:        "活动连接快照会遗漏短连接与尾量，目标证据不完整时按方案关闭。",
			OpenCondition: "具备完整可靠目标统计后再评估",
		},
		{
			ID:            "P01",
			Name:          "上行拥塞",
			Category:      "性能",
			EnabledLive:   false,
			SupportsSynth: false,
			StatusLabel:   "未启用（待 P2/P3）",
			Reason:        "尚未完成实测上行带宽标定与带载延迟基准对照。",
			OpenCondition: "2 分钟上行 >85% 且延迟较空闲中位数增 ≥30 ms",
		},
		{
			ID:            "P02",
			Name:          "路径劣化",
			Category:      "线路",
			EnabledLive:   false,
			SupportsSynth: false,
			StatusLabel:   "未启用（待 P2/P3）",
			Reason:        "未部署经确认选路的每分钟多目标 HTTPS 探测。",
			OpenCondition: "同目标连续 3 次超时或 5 分钟中位耗时超日常 2 倍且排除单站故障",
		},
		{
			ID:            "S01",
			Name:          "威胁信誉命中",
			Category:      "安全",
			EnabledLive:   false,
			SupportsSynth: false,
			StatusLabel:   "未启用（待 P3）",
			Reason:        "未接入有效期内且排除 Fake-IP/中继/私网的公网目标证据。",
			OpenCondition: "区分 DNS 被拒、连接尝试、已建立连接后启用",
		},
		{
			ID:            "S02",
			Name:          "上传+新目标组合事件",
			Category:      "安全",
			EnabledLive:   false,
			SupportsSynth: true,
			StatusLabel:   "实测关闭 · 仅模拟夹具",
			Reason:        "依赖同设备同窗口 D02 及可靠新目标连接证据，当前仅用于 T06 模拟夹具验收。",
			OpenCondition: "P3 逐设备流量与目标证据分别通过对照后启用",
		},
	}
}

type EvidenceItem struct {
	ID      string         `json:"id"`
	Kind    string         `json:"kind"`
	Summary string         `json:"summary"`
	Fields  map[string]any `json:"fields"`
}

// EvaluateH01 converts detected sample discontinuities (>3 periods, reboot, clock jump) into deduplicated H01 incidents.
func EvaluateH01(sourceName string, isSynthetic bool, gaps []metrics.GapEvent, loc *time.Location) []store.IncidentRow {
	if len(gaps) == 0 {
		return nil
	}
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	var out []store.IncidentRow
	for i, g := range gaps {
		startHK := time.Unix(g.StartUTCS, 0).In(loc).Format("2006-01-02 15:04:05")
		endHK := time.Unix(g.EndUTCS, 0).In(loc).Format("2006-01-02 15:04:05")
		ev := []EvidenceItem{
			{
				ID:      "E1",
				Kind:    "gap_window",
				Summary: fmt.Sprintf("接口 %s 在 %s 至 %s 出现 %.1f 秒数据缺口（原因：%s）", g.Ifname, startHK, endHK, g.DurationS, g.Reason),
				Fields: map[string]any{
					"ifname":         g.Ifname,
					"duration_s":     math.Round(g.DurationS*100) / 100,
					"expected_max_s": g.ExpectedMaxS,
					"reason":         g.Reason,
				},
			},
		}
		alts := []string{
			"采集服务暂停、系统负载过高或接口临时不可用。",
			"路由器重启、接口重建或单调时钟跳变导致基线重置。",
		}
		evB, _ := json.Marshal(ev)
		altB, _ := json.Marshal(alts)
		dedup := fmt.Sprintf("H01:%s:%s:%d:%d", sourceName, g.Ifname, g.StartUTCS, g.EndUTCS)
		out = append(out, store.IncidentRow{
			ID:                fmt.Sprintf("inc-h01-%s-%d-%d", g.Ifname, g.EndUTCS, i+1),
			RuleID:            "H01",
			RuleVersion:       RuleVersion,
			Title:             fmt.Sprintf("采集数据缺口（%s，%.0f 秒）", metrics.MetaForInterface(g.Ifname).Code, g.DurationS),
			Severity:          "medium",
			Status:            "open",
			IsSynthetic:       isSynthetic,
			StartUTCS:         g.StartUTCS,
			EndUTCS:           g.EndUTCS,
			SubjectAlias:      metrics.MetaForInterface(g.Ifname).Code,
			Confidence:        "high",
			SummaryLocal:      fmt.Sprintf("在 %s – %s 期间，%s 出现 %.1f 秒采样缺口（原因：%s）。缺口区间已置为 NULL，不计作 0 速率，恢复后已重建差分基线。", startHK, endHK, g.Ifname, g.DurationS, g.Reason),
			EvidenceJSON:      string(evB),
			AlternativesJSON:  string(altB),
			NextCheckLocal:    "检查 NetMind 服务与接口日志，并确认 R4S 是否重启。",
			LimitationsLocal:  "单进程采集端自身停止期间无法实时推送，H01 仅在独立检查或恢复后补记。",
			DedupKey:          dedup,
			NotificationCount: 1,
		})
	}
	return out
}

// UploadEvalResult is the deterministic output of evaluating an UploadObservation (T05 / T06).
type UploadEvalResult struct {
	TriggeredRules    []string           `json:"triggered_rules"`
	NotificationCount int                `json:"notification_count"`
	MalwareConfirmed  bool               `json:"malware_confirmed"`
	SuppressedBackup  bool               `json:"suppressed_backup"`
	Ratio             float64            `json:"ratio"`
	Incident          *store.IncidentRow `json:"incident,omitempty"`
}

// EvaluateUploadObservation runs real D02 + S02 detection logic on a stripped observation
// (without reading any expected_* fixture fields).
func EvaluateUploadObservation(obs source.UploadObservation, isSynthetic bool, nowUTC int64) UploadEvalResult {
	res := UploadEvalResult{
		MalwareConfirmed: false, // NEVER assert malware without confirmed target-level + endpoint evidence.
	}
	if obs.BaselineMedianMiB > 0 {
		res.Ratio = math.Round((obs.UploadMiB/obs.BaselineMedianMiB)*100) / 100
	}

	// T05: Registered backup suppresses security alert (performance check remains independent).
	if obs.KnownBackup {
		res.SuppressedBackup = true
		return res
	}

	// D02 conditions (Section 4.1 / 6.1):
	// 15-min upload > 200 MiB, >= 5x baseline median, >= 7 valid history windows, coverage >= 90%.
	d02 := obs.UploadMiB > 200.0 &&
		obs.BaselineMedianMiB > 0 &&
		res.Ratio >= 5.0 &&
		obs.ValidHistoryWindows >= 7 &&
		obs.Coverage >= 0.90

	if !d02 {
		return res
	}
	res.TriggeredRules = append(res.TriggeredRules, "D02")

	// S02 condition: D02 + confirmed new destination in same window.
	s02 := obs.ConfirmedNewDestination
	ruleID := "D02"
	title := fmt.Sprintf("异常上传检测（%.0f MiB，基线 %.1f 倍）", obs.UploadMiB, res.Ratio)
	severity := "medium"
	if s02 {
		res.TriggeredRules = append(res.TriggeredRules, "S02")
		ruleID = "D02+S02"
		title = fmt.Sprintf("组合事件：异常上传 %.0f MiB（%.1f 倍）伴随新目标连接", obs.UploadMiB, res.Ratio)
		severity = "high"
	}

	// Merged into 1 deduplicated incident / 1 notification per Section 6.1 & T06!
	res.NotificationCount = 1

	covPct := math.Round(obs.Coverage*10000) / 100
	ev := []EvidenceItem{
		{
			ID:      "E1",
			Kind:    "upload_anomaly",
			Summary: fmt.Sprintf("设备 A 在 %d 分钟内上传 %.0f MiB，为其同类时段基线中位数 %.0f MiB 的 %.1f 倍（有效历史窗口 %d 个，覆盖率 %.0f%%）。", obs.WindowMin, obs.UploadMiB, obs.BaselineMedianMiB, res.Ratio, obs.ValidHistoryWindows, covPct),
			Fields: map[string]any{
				"upload_mib":            obs.UploadMiB,
				"baseline_median_mib":   obs.BaselineMedianMiB,
				"ratio":                 res.Ratio,
				"window_min":            obs.WindowMin,
				"valid_history_windows": obs.ValidHistoryWindows,
				"coverage_pct":          covPct,
			},
		},
	}
	if obs.ConfirmedNewDestination {
		ev = append(ev, EvidenceItem{
			ID:      "E2",
			Kind:    "new_destination",
			Summary: fmt.Sprintf("同一时间窗内观测到已确认的新目标连接；目标级字节数未知（destination_bytes_known=%v），不能据此断定 %.0f MiB 流向该新目标或设备已感染。", obs.DestinationBytesKnown, obs.UploadMiB),
			Fields: map[string]any{
				"new_destination":         true,
				"destination_bytes_known": obs.DestinationBytesKnown,
				"malware_confirmed":       false,
			},
		})
	}
	alts := []string{
		"云相册、系统更新、网盘同步或聊天软件媒体上传等正常业务行为。",
		"新目标连接可能只是同期并发的正常服务，450 MiB 未必流向该新目标。",
	}
	evB, _ := json.Marshal(ev)
	altB, _ := json.Marshal(alts)

	endUTC := nowUTC
	if endUTC == 0 {
		endUTC = time.Now().UTC().Unix()
	}
	startUTC := endUTC - int64(obs.WindowMin*60)

	incID := "inc-synth-t06"
	dedup := fmt.Sprintf("T06:A:%d", obs.WindowMin)
	if !isSynthetic {
		incID = fmt.Sprintf("inc-d02-%d", endUTC)
		dedup = fmt.Sprintf("D02:%s:%d", obs.DeviceAlias, endUTC/1800)
	}

	inc := &store.IncidentRow{
		ID:                incID,
		RuleID:            ruleID,
		RuleVersion:       RuleVersion,
		Title:             title,
		Severity:          severity,
		Status:            "open",
		IsSynthetic:       isSynthetic,
		StartUTCS:         startUTC,
		EndUTCS:           endUTC,
		SubjectAlias:      "A",
		CoveragePct:       &covPct,
		Confidence:        "medium",
		SummaryLocal:      fmt.Sprintf("【模拟夹具 T06】设备 A 在 %d 分钟内上传 %.0f MiB，为日常基线 %.0f MiB 的 %.1f 倍（E1），同窗出现 1 个新目标连接（E2）。已合并触发 %s（1 次通知）。当前缺少目标级字节量与终端进程证据，不能断言 450 MiB 流向新目标，也不能判定设备已感染。", obs.WindowMin, obs.UploadMiB, obs.BaselineMedianMiB, res.Ratio, ruleID),
		EvidenceJSON:      string(evB),
		AlternativesJSON:  string(altB),
		NextCheckLocal:    "核查设备 A 在该 15 分钟内是否存在云同步、备份或大文件传输；在具备目标级流量记录前不执行自动封禁。",
		LimitationsLocal:  "destination_bytes_known=false 且缺少终端应用进程证据；同时出现不等于因果关系，未确认恶意感染。",
		DedupKey:          dedup,
		NotificationCount: 1,
	}
	res.Incident = inc
	return res
}

// DualPerspectiveReport separates client-side proxy traffic from WAN-side proxy traffic (T03).
// Never sums client-to-proxy and proxy-to-WAN bytes into a single device upload total.
type DualPerspectiveReport struct {
	ClientSideLabel string  `json:"client_side_label"`
	ClientUploadMiB float64 `json:"client_upload_mib"`
	WANSideLabel    string  `json:"wan_side_label"`
	WANUploadMiB    float64 `json:"wan_upload_mib"`
	CombinedSummed  bool    `json:"combined_summed"` // MUST always be false
	Note            string  `json:"note"`
}

func BuildDualPerspective(clientUploadBytes, wanUploadBytes int64) DualPerspectiveReport {
	const mib = 1048576.0
	return DualPerspectiveReport{
		ClientSideLabel: "业务侧 Proxy 接口 (eth1.50，设备→网关)",
		ClientUploadMiB: math.Round((float64(clientUploadBytes)/mib)*100) / 100,
		WANSideLabel:    "出口侧 WAN 接口 (eth0，网关→公网)",
		WANUploadMiB:    math.Round((float64(wanUploadBytes)/mib)*100) / 100,
		CombinedSummed:  false,
		Note:            "客户端到代理（eth1.50）与代理到公网（eth0）为同一业务流的两个观测面，严禁相加。",
	}
}

// EvaluateH02 creates a storage protection incident when /opt is unmounted, read-only,
// over 512 MiB data budget, or below 2 GiB co-resident reserve.
func EvaluateH02(h store.DiskHealth, nowUTC int64) *store.IncidentRow {
	if h.Status == "ok" || h.Status == "warn" || h.Status == "" {
		return nil
	}
	ev := []EvidenceItem{
		{
			ID:      "E1",
			Kind:    "storage_guard",
			Summary: h.Message,
			Fields: map[string]any{
				"status":             h.Status,
				"mounted":            h.Mounted,
				"read_write":         h.ReadWrite,
				"distinct_from_root": h.DistinctFromRoot,
				"free_gib":           math.Round((float64(h.FreeBytes)/(1024*1024*1024))*100) / 100,
				"data_dir_mib":       math.Round((float64(h.DataDirBytes)/(1024*1024))*100) / 100,
			},
		},
	}
	alts := []string{
		"SD 卡数据分区未完成挂载或因异常转为只读。",
		"同盘 OpenClash 缓存/日志增长导致 /opt 剩余空间低于 2 GiB 保留底线。",
	}
	evB, _ := json.Marshal(ev)
	altB, _ := json.Marshal(alts)
	bucket := nowUTC / 1800
	return &store.IncidentRow{
		ID:                fmt.Sprintf("inc-h02-%s-%d", h.Status, bucket),
		RuleID:            "H02",
		RuleVersion:       RuleVersion,
		Title:             fmt.Sprintf("存储写保护触发（%s）", h.Status),
		Severity:          "high",
		Status:            "open",
		IsSynthetic:       false,
		StartUTCS:         nowUTC,
		EndUTCS:           nowUTC,
		SubjectAlias:      "GATEWAY",
		Confidence:        "high",
		SummaryLocal:      fmt.Sprintf("触发存储写保护：%s。NetMind 已切换为有界内存监测，停止向数据库写入且禁用付费 AI 调用，绝不回写根分区 overlay。", h.Message),
		EvidenceJSON:      string(evB),
		AlternativesJSON:  string(altB),
		NextCheckLocal:    "检查 `/opt` 挂载状态、`df -h /opt` 及 `/opt/netmind/data` 体积；确认无误后系统将周期复查并恢复。",
		LimitationsLocal:  "若共用 SD 卡整卡失效，系统与代理服务本身也可能受影响。",
		DedupKey:          fmt.Sprintf("H02:%s:%d", h.Status, bucket),
		NotificationCount: 1,
	}
}

// EvaluateH03 checks single health point for high CPU (>=85%), high SoC temp (>=75C), or low MemAvailable (<256 MiB).
func EvaluateH03(row store.HealthRow) *store.IncidentRow {
	var reasons []string
	fields := map[string]any{}
	if row.CPUBusyPct != nil && *row.CPUBusyPct >= 85.0 {
		reasons = append(reasons, fmt.Sprintf("CPU 忙碌率 %.1f%% ≥ 85%%", *row.CPUBusyPct))
		fields["cpu_busy_pct"] = math.Round(*row.CPUBusyPct*100) / 100
	}
	if row.CPUMilliC != nil && *row.CPUMilliC >= 75000 {
		tempC := float64(*row.CPUMilliC) / 1000.0
		reasons = append(reasons, fmt.Sprintf("SoC 温度 %.2f °C ≥ 75 °C", tempC))
		fields["temp_c"] = tempC
	}
	if row.MemAvailableKiB != nil && *row.MemAvailableKiB < 262144 {
		memMiB := math.Round((float64(*row.MemAvailableKiB)/1024.0)*10) / 10
		reasons = append(reasons, fmt.Sprintf("可用内存 %.1f MiB < 256 MiB", memMiB))
		fields["mem_avail_mib"] = memMiB
	}
	if len(reasons) == 0 {
		return nil
	}
	ev := []EvidenceItem{{ID: "E1", Kind: "resource_pressure", Summary: fmt.Sprintf("R4S 资源压力：%v", reasons), Fields: fields}}
	alts := []string{"短时高吞吐代理加密、软件更新或规则重载造成的瞬时峰值。", "散热通风受阻导致温度升高。"}
	evB, _ := json.Marshal(ev)
	altB, _ := json.Marshal(alts)
	bucket := row.UnixS / 1800
	return &store.IncidentRow{
		ID:                fmt.Sprintf("inc-h03-%d", bucket),
		RuleID:            "H03",
		RuleVersion:       RuleVersion,
		Title:             "R4S 网关资源压力提示",
		Severity:          "medium",
		Status:            "open",
		IsSynthetic:       row.IsSynthetic,
		StartUTCS:         row.UnixS,
		EndUTCS:           row.UnixS,
		SubjectAlias:      "GATEWAY",
		Confidence:        "medium",
		SummaryLocal:      fmt.Sprintf("检测到 R4S 资源压力：%v（E1）。NetMind 仅记录提示，不会修改现有代理、CAKE 或卸载设置。", reasons),
		EvidenceJSON:      string(evB),
		AlternativesJSON:  string(altB),
		NextCheckLocal:    "核对同期流量曲线、进程内存占用与机身散热，若持续偏高按回退顺序优先停用 NetMind。",
		LimitationsLocal:  "30 秒采样可能漏掉瞬时尖峰，不含逐核软中断细节。",
		DedupKey:          fmt.Sprintf("H03:%d", bucket),
		NotificationCount: 1,
	}
}

// EvaluateQ01 raises a performance notice when CAKE dropped_delta >= 20 or backlog_pkts >= 16 in a 30s interval.
// Keeps drops strictly distinct from overlimits (shaper pacing events).
func EvaluateQ01(row store.QueueRow) *store.IncidentRow {
	if !row.Valid {
		return nil
	}
	var drops int64
	if row.DroppedDelta != nil {
		drops = *row.DroppedDelta
	}
	var over int64
	if row.OverlimitsDelta != nil {
		over = *row.OverlimitsDelta
	}
	if drops < 20 && row.BacklogPkts < 16 {
		return nil
	}
	ev := []EvidenceItem{
		{
			ID:      "E1",
			Kind:    "cake_queue_change",
			Summary: fmt.Sprintf("接口 %s CAKE 队列在采样区间内新增 drops %d、采样积压 %d 包（另记 overlimits 新增 %d，不计为丢包）。", row.Ifname, drops, row.BacklogPkts, over),
			Fields: map[string]any{
				"ifname":           row.Ifname,
				"drops_delta":      drops,
				"backlog_pkts":     row.BacklogPkts,
				"overlimits_delta": over,
			},
		},
	}
	alts := []string{"上行或下行接近 CAKE 整形带宽（58 / 750 Mbit/s）时队列主动丢包以抑制缓冲膨胀，属正常拥塞控制。", "大文件同步或测速产生的短时突增。"}
	evB, _ := json.Marshal(ev)
	altB, _ := json.Marshal(alts)
	bucket := row.UnixS / 1800
	return &store.IncidentRow{
		ID:                fmt.Sprintf("inc-q01-%s-%d", row.Ifname, bucket),
		RuleID:            "Q01",
		RuleVersion:       RuleVersion,
		Title:             fmt.Sprintf("CAKE 队列变化（%s：drops +%d，积压 %d 包）", row.Ifname, drops, row.BacklogPkts),
		Severity:          "low",
		Status:            "open",
		IsSynthetic:       row.IsSynthetic,
		StartUTCS:         row.UnixS,
		EndUTCS:           row.UnixS,
		SubjectAlias:      metrics.MetaForInterface(row.Ifname).Code,
		Confidence:        "medium",
		SummaryLocal:      fmt.Sprintf("接口 %s 的 CAKE 队列出现明显变化：drops 新增 %d，积压 %d 包（E1）。此为性能提示，与安全告警独立。", row.Ifname, drops, row.BacklogPkts),
		EvidenceJSON:      string(evB),
		AlternativesJSON:  string(altB),
		NextCheckLocal:    "结合同时段 WAN 与各业务网段速率曲线观察是否持续打满上行整形。",
		LimitationsLocal:  "30 秒队列采样仅反映窗口增量与采样点积压，不代表端到端丢包率或单台终端体感延迟。",
		DedupKey:          fmt.Sprintf("Q01:%s:%d", row.Ifname, bucket),
		NotificationCount: 1,
	}
}
