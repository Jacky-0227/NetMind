package assistant

import (
	"context"
	"fmt"
	"strings"

	"netmind/internal/rules"
)

// LiveContext provides strictly desensitized live gateway metrics for focused Q&A
// and performance+security correlated diagnosis. TopDeviceTag is local-only and MUST
// NEVER be copied into SanitizedPayload.
type LiveContext struct {
	HasLive        bool
	RouterUptimeS  int64
	ServiceUptimeS int64
	ProcessRSSMiB  float64
	HasProcessRSS  bool

	MemTotalGiB    float64
	MemAvailGiB    float64
	MemUsedGiB     float64
	MemUsedPct     float64
	MinMemAvailGiB float64
	HasMem         bool

	CPUCurPct  float64
	CPUMeanPct float64
	CPUP95Pct  float64
	HasCPU     bool

	TempCurC float64
	TempMaxC float64
	HasTemp  bool

	StorageOK        bool
	StorageFreeGiB   float64
	StorageUsedPct   float64
	DataDirMiB       float64
	StorageBudgetMiB int64
	DBMiB            float64
	HasStorage       bool

	DownNowKbps   float64
	UpNowKbps     float64
	DownAvgKbps   float64
	UpAvgKbps     float64
	UpPeakKbps    float64
	UploadCapMbps float64
	UploadUtilPct float64
	HasWAN        bool

	QueueDrops      int64
	QueueOverlimits int64
	QueueMaxBacklog int64
	CTCurrent       int64
	CTMin           int64
	CTMax           int64
	CTLimit         int64
	HasQueue        bool

	ProxyRoutes       map[string]int
	OnlineDevices     int
	ActiveDevices     int
	ZoneCounts        map[string]int
	TopDeviceTag      string // LOCAL ONLY — never included in outbound SanitizedPayload
	TopDeviceZone     string
	TopDeviceUpBytes  int64
	TopDeviceSec      int64
	TopDeviceSharePct float64
	TopDeviceLinks    int64
	SnapshotFresh     bool
	CoreOK            bool
	APOK              bool
	ServicesOK        bool

	CNLatestMS     int64
	CNMedianMS     float64
	CNFailures     int
	GlobalLatestMS int64
	GlobalMedianMS float64
	GlobalFailures int
	HasProbes      bool

	OpenAlerts24h       int
	SecurityAlerts24h   int
	NewDeviceNotices24h int
	UnreviewedAlerts    int
	AlertsByRule24h     map[string]int
	TopDeviceAlertRules []string // fixed security/anomaly rule IDs only (D02/D03/S01/S02)

	// LOCAL-ONLY raw snapshot slices for reversible aliasing (aliasVault).
	// MUST NEVER be marshaled directly into outbound SanitizedPayload!
	Devices         []LiveDeviceSnapshot
	Proxies         []LiveProxySnapshot
	RecentIncidents []LiveIncidentBrief
	ThreatReady     bool
	ThreatSources   int
	ThreatTotalIOCs int
}

type LiveDeviceSnapshot struct {
	Tag          string
	Name         string
	Zone         string
	State        string
	UpBytesNow   int64
	DownBytesNow int64
	SecNow       int64
	Up24hBytes   int64
	Down24hBytes int64
	Links        int64
	TopNode      string
	Nodes        map[string]int
	TopServices  []string
	TopTargets   []LiveTargetBrief
}

type LiveTargetBrief struct {
	IP      string
	Port    int
	Proto   string
	Host    string
	Vendor  string
	Route   string
	TxBytes int64
	RxBytes int64
	Hits    int64
	Threat  int
}

type LiveProxySnapshot struct {
	Group string
	Type  string
	Now   string
	Delay int
}

type LiveIncidentBrief struct {
	ID         string
	RuleID     string
	Title      string
	Severity   string
	Status     string
	UserLabel  string
	DeviceTag  string
	DeviceName string
	TimeHM     string
	Summary    string
	TargetIP   string
	TargetPort int
	TargetHost string
	Proto      string
	Route      string
}

func formatDurationCN(sec int64) string {
	if sec < 60 {
		return fmt.Sprintf("%d 秒", sec)
	}
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	switch {
	case days > 0:
		return fmt.Sprintf("%d 天 %d 小时", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d 小时 %d 分钟", hours, mins)
	default:
		return fmt.Sprintf("%d 分钟", mins)
	}
}

func formatSpeedCN(kbps float64) string {
	bps := kbps * 125.0 // kbit/s -> B/s
	switch {
	case bps >= 1e6:
		return fmt.Sprintf("%.2f MB/s", bps/1e6)
	case bps >= 1e3:
		return fmt.Sprintf("%.0f KB/s", bps/1e3)
	default:
		return fmt.Sprintf("%.0f B/s", bps)
	}
}

func formatMemGB(gib float64) string {
	if gib < 1.0 {
		return fmt.Sprintf("%.0f MB", gib*1024.0)
	}
	return fmt.Sprintf("%.2f GB", gib)
}

func (s *Service) askFocusedLive(ctx context.Context, req AskRequest, intent string) (*AssistantResult, error) {
	if s.LiveSnapshot == nil {
		return nil, nil
	}
	lc := s.LiveSnapshot(ctx)
	if !lc.HasLive {
		return nil, nil
	}

	var facts []SanitizedFact
	var evDetails []rules.EvidenceItem
	addFact := func(id, kind, summary string, fields map[string]any) {
		facts = append(facts, SanitizedFact{ID: id, Fields: fields})
		evDetails = append(evDetails, rules.EvidenceItem{ID: id, Kind: kind, Summary: summary, Fields: fields})
	}

	subject := "GATEWAY"
	localDevice := ""
	var localAns StructuredAnswer
	extraPrompt := ""

	switch intent {
	case "memory_status":
		if !lc.HasMem {
			return nil, nil
		}
		fields := map[string]any{
			"mem_avail_gb":     round2(lc.MemAvailGiB),
			"min_mem_avail_gb": round2(lc.MinMemAvailGiB),
		}
		var sum string
		if lc.MemTotalGiB > 0 {
			fields["mem_total_gb"] = round2(lc.MemTotalGiB)
			fields["mem_used_gb"] = round2(lc.MemUsedGiB)
			fields["mem_used_pct"] = round2(lc.MemUsedPct)
			sum = fmt.Sprintf("路由器目前内存已用 %s / 共 %s（占用约 %.1f%%），剩余可用 %s。",
				formatMemGB(lc.MemUsedGiB), formatMemGB(lc.MemTotalGiB), lc.MemUsedPct, formatMemGB(lc.MemAvailGiB))
		} else {
			sum = fmt.Sprintf("路由器当前可用内存约 %s（近期最低可用 %s）。", formatMemGB(lc.MemAvailGiB), formatMemGB(lc.MinMemAvailGiB))
		}
		if lc.HasProcessRSS {
			fields["netmind_rss_mb"] = round2(lc.ProcessRSSMiB)
			sum += fmt.Sprintf(" NetMind 自身占用约 %.1f MB。", lc.ProcessRSSMiB)
		}
		addFact("E1", "memory_status", sum, fields)
		next := "当前内存充裕，无需处理。"
		if lc.MemUsedPct >= 80 {
			next = "内存占用偏高，建议检查路由器上运行的代理或其他常驻服务。"
		}
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"Linux 会将部分空闲内存用于文件缓存，真正可随时分配的余量以“剩余可用内存”为准。"},
			NextCheck:    next,
			Limitations:  "仅反映 R4S 路由器整机内存与 NetMind 自身占用，不包含其他终端设备的内存。",
		}
		extraPrompt = " 用户问的是路由器当前内存占用，必须直接给出已用、总计、占用比例或剩余可用内存，严禁扯到队列超限或丢包。"

	case "temp_status":
		if !lc.HasTemp {
			return nil, nil
		}
		fields := map[string]any{
			"temp_current_c": round2(lc.TempCurC),
			"temp_max_c":     round2(lc.TempMaxC),
		}
		level := "正常凉爽"
		next := "散热状态良好，无需处理。"
		if lc.TempCurC >= 75 {
			level = "偏热"
			next = "温度偏高，建议检查 R4S 摆放通风环境与高负载进程。"
		} else if lc.TempCurC >= 60 {
			level = "温热但仍在安全范围内"
		}
		sum := fmt.Sprintf("路由器当前温度约 %.1f °C（近一小时最高 %.1f °C），处于%s状态。", lc.TempCurC, lc.TempMaxC, level)
		addFact("E1", "temp_status", sum, fields)
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"室内环境温度和持续高带宽转发/代理加解密会影响外壳与芯片温升。"},
			NextCheck:    next,
			Limitations:  "温度来自路由器板载传感器，每 30 秒采样一次。",
		}
		extraPrompt = " 用户问的是路由器温度，请直接回答当前温度、近期最高温和是否正常。"

	case "cpu_status":
		if !lc.HasCPU {
			return nil, nil
		}
		fields := map[string]any{
			"cpu_current_pct": round2(lc.CPUCurPct),
			"cpu_mean_pct":    round2(lc.CPUMeanPct),
			"cpu_p95_pct":     round2(lc.CPUP95Pct),
		}
		level := "很轻松"
		next := "路由器处理器余量充足，无需处理。"
		if lc.CPUCurPct >= 80 || lc.CPUP95Pct >= 85 {
			level = "负载较高"
			next = "CPU 负载偏高，建议查看是否有大流量代理转发或高速下载正在进行。"
		} else if lc.CPUCurPct >= 45 {
			level = "中等负载"
		}
		sum := fmt.Sprintf("路由器当前 CPU 占用约 %.1f%%（近一小时平均 %.1f%%，高分位 %.1f%%），目前%s。", lc.CPUCurPct, lc.CPUMeanPct, lc.CPUP95Pct, level)
		addFact("E1", "cpu_status", sum, fields)
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"短时突发转发可能让瞬时占用高于 30 秒采样均值。"},
			NextCheck:    next,
			Limitations:  "仅反映 R4S 整机 CPU 忙碌率，不按单个进程拆分。",
		}
		extraPrompt = " 用户问的是路由器 CPU 占用与负载，请直接回答当前占用、均值和是否繁忙。"

	case "storage_status":
		if !lc.HasStorage {
			return nil, nil
		}
		fields := map[string]any{
			"storage_ok":        lc.StorageOK,
			"free_gb":           round2(lc.StorageFreeGiB),
			"used_pct":          round2(lc.StorageUsedPct),
			"netmind_data_mb":   round2(lc.DataDirMiB),
			"netmind_budget_mb": lc.StorageBudgetMiB,
			"db_size_mb":        round2(lc.DBMiB),
		}
		statusTxt := "读写正常"
		next := "存储空间非常充足，无需清理。"
		if !lc.StorageOK {
			statusTxt = "已触发保护暂停写入"
			next = "请检查 SD 卡挂载状态或剩余空间是否不足。"
		}
		sum := fmt.Sprintf("存储分区当前剩余约 %.2f GB（已用 %.1f%%），状态%s。NetMind 数据共占 %.1f MB（预算上限 %d MB）。",
			lc.StorageFreeGiB, lc.StorageUsedPct, statusTxt, lc.DataDirMiB, lc.StorageBudgetMiB)
		addFact("E1", "storage_status", sum, fields)
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"NetMind 按保留期自动清理过期分钟/小时汇总，不会无限增长。"},
			NextCheck:    next,
			Limitations:  "仅统计 NetMind 所在扩展数据分区（/opt），不包含系统根分区其他软件缓存。",
		}
		extraPrompt = " 用户问的是磁盘/存储空间，请直接回答剩余空间、已用比例和 NetMind 占用大小。"

	case "uptime_status":
		fields := map[string]any{
			"router_uptime_s":  lc.RouterUptimeS,
			"service_uptime_s": lc.ServiceUptimeS,
		}
		sum := fmt.Sprintf("路由器已连续稳定运行 %s，NetMind 监控服务已运行 %s。", formatDurationCN(lc.RouterUptimeS), formatDurationCN(lc.ServiceUptimeS))
		addFact("E1", "uptime_status", sum, fields)
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"若服务运行时长短于路由器开机时长，通常是因为手动升级或重启了 NetMind 服务。"},
			NextCheck:    "可在设置页随时查看服务运行时长与提交批次。",
			Limitations:  "开机时长统计自最近一次路由器启动。",
		}
		extraPrompt = " 用户问的是运行/开机时长，请直接给出路由器与服务连续运行时间。"

	case "current_speed":
		if !lc.HasWAN {
			return nil, nil
		}
		fields := map[string]any{
			"down_kbps":       round2(lc.DownNowKbps),
			"up_kbps":         round2(lc.UpNowKbps),
			"down_avg_kbps":   round2(lc.DownAvgKbps),
			"up_avg_kbps":     round2(lc.UpAvgKbps),
			"upload_cap_mbps": round2(lc.UploadCapMbps),
			"upload_util_pct": round2(lc.UploadUtilPct),
		}
		sum := fmt.Sprintf("家里当前实时网速：下载约 %s，上传约 %s（上行约占宽带 %.1f%%）。近一小时平均下载 %s、上传 %s。",
			formatSpeedCN(lc.DownNowKbps), formatSpeedCN(lc.UpNowKbps), lc.UploadUtilPct,
			formatSpeedCN(lc.DownAvgKbps), formatSpeedCN(lc.UpAvgKbps))
		addFact("E1", "current_speed", sum, fields)
		next := "当前带宽余量充足。"
		if lc.UploadUtilPct >= 75 {
			next = "上行占用较高，建议在设备页查看哪台设备正在大量上传。"
		}
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"实时速率按最近 10 秒统计，短时网页突发峰值可能略高于均值。"},
			NextCheck:    next,
			Limitations:  "仅包含经过 R4S 路由器的全屋流量，不含旁路直连光猫的流量。",
		}
		extraPrompt = " 用户问的是当前实时网速，请直接给出下载、上传速度（每秒 KB 或 MB）和宽带占用比例。"

	case "online_devices":
		if !lc.SnapshotFresh && lc.OnlineDevices == 0 {
			return nil, nil
		}
		fields := map[string]any{
			"online_devices": lc.OnlineDevices,
			"active_devices": lc.ActiveDevices,
			"snapshot_fresh": lc.SnapshotFresh,
		}
		var zoneParts []string
		for _, z := range []string{"Proxy", "Direct", "Game"} {
			if c := lc.ZoneCounts[z]; c > 0 {
				fields["zone_"+strings.ToLower(z)] = c
				zName := map[string]string{"Proxy": "代理网", "Direct": "直连网", "Game": "游戏网"}[z]
				zoneParts = append(zoneParts, fmt.Sprintf("%s %d 台", zName, c))
			}
		}
		sum := fmt.Sprintf("当前在线设备共 %d 台", lc.OnlineDevices)
		if len(zoneParts) > 0 {
			sum += "（" + strings.Join(zoneParts, "、") + "）"
		}
		if lc.ActiveDevices > 0 {
			sum += fmt.Sprintf("，其中 %d 台近期有活跃流量。", lc.ActiveDevices)
		} else {
			sum += "。"
		}
		addFact("E1", "online_devices", sum, fields)
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"休眠中的手机或使用随机私有地址的终端在断网后可能只保留短期租约记录。"},
			NextCheck:    "前往“设备”页可查看每台设备的名称、网段和实时用量。",
			Limitations:  "仅统计经过 R4S 分配租约或无线关联的终端。",
		}
		extraPrompt = " 用户问的是当前在线设备数量，请直接告知在线总数和各网段分布。"

	case "conntrack_status":
		if !lc.HasQueue || lc.CTLimit <= 0 {
			return nil, nil
		}
		pct := round2(float64(lc.CTCurrent) * 100.0 / float64(lc.CTLimit))
		fields := map[string]any{
			"ct_current": lc.CTCurrent,
			"ct_min":     lc.CTMin,
			"ct_max":     lc.CTMax,
			"ct_limit":   lc.CTLimit,
			"ct_pct":     pct,
		}
		sum := fmt.Sprintf("路由器当前并发连接数约 %d（近一小时范围 %d–%d），上限 %d，仅占用约 %.2f%%，余量非常充足。",
			lc.CTCurrent, lc.CTMin, lc.CTMax, lc.CTLimit, pct)
		if pct >= 50 {
			sum = fmt.Sprintf("路由器当前并发连接数约 %d（上限 %d，占比 %.1f%%），连接数偏高。", lc.CTCurrent, lc.CTLimit, pct)
		}
		addFact("E1", "conntrack_status", sum, fields)
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"BT 下载、P2P 或多终端并发视频会显著抬高连接数。"},
			NextCheck:    "若连接数持续走高，可在设备页查看哪台终端活跃连接最多。",
			Limitations:  "连接数每 30 秒采样一次。",
		}
		extraPrompt = " 用户问的是路由器连接数，请直接回答当前连接数、上限和占用比例。"

	case "diagnose_lag":
		// Performance + Device + Route + Security correlated diagnosis (Image 1!).
		if lc.HasWAN {
			addFact("E1", "bandwidth_state", fmt.Sprintf("实时下载 %s、上传 %s，上行约占宽带 %.1f%%（近一小时峰值上行 %s）。",
				formatSpeedCN(lc.DownNowKbps), formatSpeedCN(lc.UpNowKbps), lc.UploadUtilPct, formatSpeedCN(lc.UpPeakKbps)), map[string]any{
				"down_kbps":       round2(lc.DownNowKbps),
				"up_kbps":         round2(lc.UpNowKbps),
				"up_peak_kbps":    round2(lc.UpPeakKbps),
				"upload_cap_mbps": round2(lc.UploadCapMbps),
				"upload_util_pct": round2(lc.UploadUtilPct),
			})
		}
		if lc.HasQueue || lc.HasCPU || lc.HasTemp {
			addFact("E2", "router_queue_health", fmt.Sprintf("队列丢包 +%d、最大积压 %d 包；CPU 当前 %.1f%%，温度 %.1f °C。",
				lc.QueueDrops, lc.QueueMaxBacklog, lc.CPUCurPct, lc.TempCurC), map[string]any{
				"queue_drops":       lc.QueueDrops,
				"queue_overlimits":  lc.QueueOverlimits,
				"queue_max_backlog": lc.QueueMaxBacklog,
				"cpu_current_pct":   round2(lc.CPUCurPct),
				"temp_current_c":    round2(lc.TempCurC),
			})
		}
		if lc.TopDeviceUpBytes > 0 && lc.TopDeviceSec > 0 && (lc.UploadUtilPct >= 10.0 || len(lc.TopDeviceAlertRules) > 0) {
			subject = "A"
			localDevice = s.deviceLabel(ctx, lc.TopDeviceTag)
			f := map[string]any{
				"top_device_upload_bytes": lc.TopDeviceUpBytes,
				"top_device_interval_s":   lc.TopDeviceSec,
				"top_device_share_pct":    round2(lc.TopDeviceSharePct),
				"top_device_links":        lc.TopDeviceLinks,
				"top_device_has_alerts":   len(lc.TopDeviceAlertRules) > 0,
			}
			if len(lc.TopDeviceAlertRules) > 0 {
				f["top_device_alert_rules"] = lc.TopDeviceAlertRules
			}
			addFact("E3", "top_device", fmt.Sprintf("近期上传最多设备占约 %.0f%%（最近 %d 秒上传 %s，活跃连接 %d 条）。",
				lc.TopDeviceSharePct, lc.TopDeviceSec, friendlyBytes(float64(lc.TopDeviceUpBytes)), lc.TopDeviceLinks), f)
		}
		routeAndSec := map[string]any{
			"security_anomaly_alerts_24h": lc.SecurityAlerts24h,
			"new_device_notices_24h":      lc.NewDeviceNotices24h,
			"core_ok":                     lc.CoreOK,
		}
		var routeParts []string
		if lc.HasProbes {
			if lc.CNLatestMS >= 0 {
				routeAndSec["cn_latest_ms"] = lc.CNLatestMS
				routeParts = append(routeParts, fmt.Sprintf("国内参考延迟 %d ms", lc.CNLatestMS))
			}
			routeAndSec["cn_failures"] = lc.CNFailures
			if lc.GlobalLatestMS >= 0 {
				routeAndSec["global_latest_ms"] = lc.GlobalLatestMS
				routeParts = append(routeParts, fmt.Sprintf("境外参考延迟 %d ms", lc.GlobalLatestMS))
			}
			routeAndSec["global_failures"] = lc.GlobalFailures
		}
		for rcode, cnt := range lc.AlertsByRule24h {
			if cnt > 0 && rcode != "D01" && rcode != "H01" {
				routeAndSec["alert_"+strings.ToLower(rcode)] = cnt
			}
		}
		routeLine := "暂无近期探针记录"
		if len(routeParts) > 0 {
			routeLine = strings.Join(routeParts, "，")
		}
		addFact("E4", "route_and_security", fmt.Sprintf("%s；近24小时异常或安全告警 %d 条。", routeLine, lc.SecurityAlerts24h), routeAndSec)

		// Build human, correlated local summary
		var diag []string
		var nextSteps []string
		if lc.UploadUtilPct >= 75 {
			line := fmt.Sprintf("当前宽带上行利用率达到 %.0f%%，容易引起游戏高延迟或卡顿", lc.UploadUtilPct)
			if lc.TopDeviceSharePct >= 40 {
				line += fmt.Sprintf("，其中单台设备占了约 %.0f%% 的上传带宽", lc.TopDeviceSharePct)
			}
			diag = append(diag, line+"。")
			if len(lc.TopDeviceAlertRules) > 0 {
				diag = append(diag, "该设备同期存在异常上传或连接告警，建议优先排查后台应用或云同步。")
			}
			nextSteps = append(nextSteps, "先在设备页核对该设备的后台备份/上传任务，暂停后观察延迟是否恢复。")
		} else if lc.QueueDrops > 0 || lc.QueueMaxBacklog > 10 {
			diag = append(diag, fmt.Sprintf("近期路由器出口队列出现拥堵（丢包 %d，积压 %d 包），可能导致游戏或通话抖动。", lc.QueueDrops, lc.QueueMaxBacklog))
			nextSteps = append(nextSteps, "排查同时段大流量下载或上传设备，必要时避开高峰时段。")
		} else if lc.CNFailures > 0 || lc.GlobalFailures > 0 || (lc.GlobalLatestMS > 250) || (lc.CNLatestMS > 150) {
			diag = append(diag, fmt.Sprintf("路由器本地带宽与负载空闲（上行占用 %.1f%%、CPU %.1f%%），无安全异常告警，但出口线路探测偏慢或存在波动（%s）。", lc.UploadUtilPct, lc.CPUCurPct, routeLine))
			nextSteps = append(nextSteps, "重点检查上游宽带或代理节点延迟，可在设备页手动触发一次线路测速对比。")
		} else {
			msg := fmt.Sprintf("路由器侧目前未发现拥堵：实时上行仅占宽带 %.1f%%，队列无丢包，CPU %.1f%%、温度 %.1f °C", lc.UploadUtilPct, lc.CPUCurPct, lc.TempCurC)
			if len(routeParts) > 0 {
				msg += "，" + routeLine
			}
			msg += "。"
			if lc.SecurityAlerts24h > 0 {
				msg += fmt.Sprintf("近24小时有 %d 条异常告警，但当前实时转发正常。", lc.SecurityAlerts24h)
			} else {
				msg += "如果此时游戏依然高延迟，大概率来自游戏服务器本身、代理节点或局域网 Wi-Fi 信号干扰。"
			}
			diag = append(diag, msg)
			nextSteps = append(nextSteps, "排查游戏设备是 Wi-Fi 还是有线连接，并核对当前代理节点或游戏区服延迟。")
		}
		if len(facts) == 0 {
			return nil, nil
		}
		localAns = StructuredAnswer{
			Summary:     strings.Join(diag, " "),
			EvidenceIDs: validEvidenceIDSlice(facts),
			Alternatives: []string{
				"Wi-Fi 无线干扰、上游运营商国际出口波动或游戏服务器本身抖动，不会在路由器带宽统计上表现为满载。",
				"代理分流节点延迟变化需要结合境外参考探测与节点自身测速确认。",
			},
			NextCheck:   strings.Join(nextSteps, " "),
			Limitations: "路由器可精准监测宽带上行利用率、队列与设备占比，但无法直接测量终端到游戏服务器的内网 Wi-Fi 或对端服务器拥堵。",
		}
		extraPrompt = " 用户在排查网络卡顿/游戏高延迟原因。请按【诊断结论 + 关联设备/安全线索（如有）+ 明确排查方向】的思路用自然易懂的中文回答，直接引用上行利用率、设备占比、队列丢包和线路延迟，不要敷衍。"

	case "router_overview":
		// Holistic network + router health + online devices + security status report!
		healthFields := map[string]any{
			"router_uptime_s": lc.RouterUptimeS,
			"storage_ok":      lc.StorageOK,
		}
		var hParts []string
		if lc.HasCPU {
			healthFields["cpu_current_pct"] = round2(lc.CPUCurPct)
			hParts = append(hParts, fmt.Sprintf("CPU %.1f%%", lc.CPUCurPct))
		}
		if lc.HasTemp {
			healthFields["temp_current_c"] = round2(lc.TempCurC)
			hParts = append(hParts, fmt.Sprintf("温度 %.1f °C", lc.TempCurC))
		}
		if lc.HasMem && lc.MemTotalGiB > 0 {
			healthFields["mem_used_gb"] = round2(lc.MemUsedGiB)
			healthFields["mem_total_gb"] = round2(lc.MemTotalGiB)
			healthFields["mem_used_pct"] = round2(lc.MemUsedPct)
			hParts = append(hParts, fmt.Sprintf("内存已用 %s / %s（%.1f%%）", formatMemGB(lc.MemUsedGiB), formatMemGB(lc.MemTotalGiB), lc.MemUsedPct))
		}
		addFact("E1", "gateway_health", "路由器健康："+strings.Join(hParts, "，"), healthFields)

		netFields := map[string]any{
			"online_devices":  lc.OnlineDevices,
			"queue_drops":     lc.QueueDrops,
			"upload_util_pct": round2(lc.UploadUtilPct),
			"down_kbps":       round2(lc.DownNowKbps),
			"up_kbps":         round2(lc.UpNowKbps),
		}
		if lc.HasProbes {
			if lc.CNLatestMS >= 0 {
				netFields["cn_latest_ms"] = lc.CNLatestMS
			}
			if lc.GlobalLatestMS >= 0 {
				netFields["global_latest_ms"] = lc.GlobalLatestMS
			}
		}
		addFact("E2", "network_state", fmt.Sprintf("在线设备 %d 台，实时下载 %s / 上传 %s，队列丢包 +%d。", lc.OnlineDevices, formatSpeedCN(lc.DownNowKbps), formatSpeedCN(lc.UpNowKbps), lc.QueueDrops), netFields)

		secFields := map[string]any{
			"security_anomaly_alerts_24h": lc.SecurityAlerts24h,
			"new_device_notices_24h":      lc.NewDeviceNotices24h,
			"unreviewed_events":           lc.UnreviewedAlerts,
		}
		addFact("E3", "security_state", fmt.Sprintf("近24小时安全与异常告警 %d 条，新设备首次接入提醒 %d 条。", lc.SecurityAlerts24h, lc.NewDeviceNotices24h), secFields)

		overall := "家里网络和路由器目前整体运行正常"
		next := "各项指标均处于健康区间，无需额外操作。"
		if lc.QueueDrops > 0 || lc.CPUCurPct >= 80 || lc.TempCurC >= 75 || !lc.StorageOK {
			overall = "路由器或网络有指标值得关注"
			next = "建议在总览页检查负载/存储提醒或查看近期事件。"
		} else if lc.SecurityAlerts24h > 0 {
			overall = fmt.Sprintf("路由器运行稳定，但近24小时有 %d 条异常告警", lc.SecurityAlerts24h)
			next = "建议抽空在“事件”页核对一下异常提醒。"
		}
		sum := overall + "："
		if len(hParts) > 0 {
			sum += strings.Join(hParts, "，") + "；"
		}
		sum += fmt.Sprintf("当前在线 %d 台设备，实时下载 %s、上传 %s", lc.OnlineDevices, formatSpeedCN(lc.DownNowKbps), formatSpeedCN(lc.UpNowKbps))
		if lc.HasProbes && lc.CNLatestMS >= 0 && lc.GlobalLatestMS >= 0 {
			sum += fmt.Sprintf("，国内/境外探测 %d ms / %d ms", lc.CNLatestMS, lc.GlobalLatestMS)
		}
		if lc.SecurityAlerts24h == 0 && lc.NewDeviceNotices24h > 0 {
			sum += fmt.Sprintf("，无安全异常告警（有 %d 条新设备首次记录待确认）。", lc.NewDeviceNotices24h)
		} else if lc.SecurityAlerts24h == 0 {
			sum += "，近24小时无安全告警。"
		} else {
			sum += fmt.Sprintf("，近24小时有 %d 条异常告警。", lc.SecurityAlerts24h)
		}
		localAns = StructuredAnswer{
			Summary:      sum,
			EvidenceIDs:  validEvidenceIDSlice(facts),
			Alternatives: []string{"实时状态反映当前与近一小时表现，如需查多日累计可在问题中指定“今天”或“近七天”。"},
			NextCheck:    next,
			Limitations:  "仅反映经过 R4S 网关的观测数据，不包含设备本地应用权限与旁路流量。",
		}
		extraPrompt = " 用户想了解家里网络和路由器的整体状态或日报，请用自然简洁的 2–3 句话总结：路由器健康（内存/CPU/温度）、在线设备与实时速度、出口线路与安全状态。"

	default:
		return nil, nil
	}

	payload := SanitizedPayload{
		Source:  "live",
		Intent:  intent,
		Subject: subject,
		Facts:   facts,
	}
	res, err := s.executeWithPolicy(ctx, execParams{
		endpoint:        "/api/v1/assistant/ask",
		intent:          intent,
		isSynthetic:     false,
		systemPrompt:    systemPromptAsk + extraPrompt,
		payload:         payload,
		evidenceDetails: evDetails,
		localAns:        localAns,
		useCloud:        req.UseCloud,
		previewOnly:     req.PreviewOnly,
		toolCallsUsed:   1,
	})
	if res != nil && localDevice != "" {
		res.LocalDevice = localDevice
	}
	return res, err
}
