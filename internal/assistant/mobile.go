package assistant

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

func friendlyBytes(n float64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", n/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", n/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.0f KB", n/1e3)
	default:
		return fmt.Sprintf("%.0f 字节", n)
	}
}

var internalJargon = regexp.MustCompile(`(?i)(\bmib\b|\bgib\b|\bkbit\b|conntrack|overlimit|eth[0-9]|(?:\b|[（(])(?:[DQHPS]0[0-9]|E[0-9]{1,2})(?:\b|[）)])|[a-z]+_[a-z]+|\b[a-f0-9]{12}\b|设备\s*[A-Z]|自然分钟|证据编号|脱敏|字段名)`)

func usableMobileSummary(text string) bool {
	s := strings.TrimSpace(text)
	if s == "" || utf8.RuneCountInString(s) > 800 {
		return false
	}
	if strings.ContainsAny(s, "{}") || internalJargon.MatchString(s) {
		return false
	}
	s = strings.NewReplacer("是否已感染", "是否感染", "无法确认已感染", "无法确认感染", "不能断言已感染", "不能断言感染", "没有证据表明已感染", "缺乏感染证据").Replace(s)
	return !containsAny(s, "确认为木马", "已中毒", "已感染", "已入侵", "绝对安全", "确定感染", "已排除木马")
}

func polishCloudSummary(text string) (string, bool) {
	s := strings.TrimSpace(text)
	if s == "" || strings.ContainsAny(s, "{}") {
		return "", false
	}
	check := strings.NewReplacer("是否已感染", "是否感染", "无法确认已感染", "无法确认感染", "不能断言已感染", "不能断言感染", "没有证据表明已感染", "缺乏感染证据").Replace(s)
	if containsAny(check, "确认为木马", "已中毒", "已感染", "已入侵", "绝对安全", "确定感染", "已排除木马") {
		return "", false
	}
	s = strings.NewReplacer(" MiB", " MB", " GiB", " GB", " KiB", " KB", "MiB", " MB", "GiB", " GB", "kbit/s", "kbps").Replace(s)
	return s, true
}

func mobileSummary(r *AssistantResult) string {
	if r.AnalysisMode == "cloud" && r.SanitizedPreview.Query != "" {
		if polished, ok := polishCloudSummary(r.Answer.Summary); ok {
			return polished
		}
	}
	facts := r.SanitizedPreview.Facts
	if len(facts) == 0 {
		if usableMobileSummary(r.Answer.Summary) {
			return r.Answer.Summary
		}
		return "这个时段的记录不够，暂时无法判断。"
	}
	f := facts[0].Fields
	if f["requested_covered"] == false {
		return "没有这个时段的记录。"
	}
	if r.AnalysisMode == "cloud" && usableMobileSummary(r.Answer.Summary) {
		return r.Answer.Summary
	}
	number := func(v any) float64 {
		switch x := v.(type) {
		case float64:
			return x
		case int64:
			return float64(x)
		case int:
			return float64(x)
		case uint64:
			return float64(x)
		}
		return 0
	}
	switch r.Intent {
	case "memory_status", "temp_status", "cpu_status", "storage_status", "uptime_status", "current_speed", "online_devices", "conntrack_status", "diagnose_lag", "router_overview":
		if usableMobileSummary(r.LocalAuthoritative.Summary) {
			return r.LocalAuthoritative.Summary
		}
	case "peak_upload", "peak_download":
		dir, key := "上传", "wan_up_peak_"
		if r.Intent == "peak_download" {
			dir, key = "下载", "wan_down_peak_"
		}
		stamp, _ := f[key+"time"].(string)
		if stamp != "" && number(f[key+"kbps"]) > 0 {
			return fmt.Sprintf("%s 左右%s最快，约每秒 %s。", stamp, dir, friendlyBytes(number(f[key+"kbps"])*125))
		}
		return "暂时看不出哪个时段" + dir + "最多。"
	case "wan_period", "usage", "follow_wan":
		down, up := f["down_mib"], f["up_mib"]
		if r.Intent == "follow_wan" {
			down, up = f["download_mib"], f["upload_mib"]
		}
		return fmt.Sprintf("已记录下载 %s，上传 %s。", friendlyBytes(number(down)*1048576), friendlyBytes(number(up)*1048576))
	case "device_period", "who_uploaded":
		if n, ok := f["top_upload_bytes"]; ok {
			return "这台设备上传最多，约 " + friendlyBytes(number(n)) + "。"
		}
		return "只能看到全屋总流量，暂时分不清是哪台设备在上传。"
	case "follow_devices":
		return fmt.Sprintf("下载了 %s，上传了 %s。", friendlyBytes(number(f["download_mib"])*1048576), friendlyBytes(number(f["upload_mib"])*1048576))
	case "coverage_gaps":
		if n := number(f["gap_events"]); n > 0 {
			return fmt.Sprintf("这段时间有 %.0f 次记录中断。", n)
		}
		return "这段时间没有记录到采集中断。"
	case "follow_events":
		n := 0
		for _, v := range facts {
			n += int(number(v.Fields["count"]))
		}
		return fmt.Sprintf("这段时间有 %d 条事件。", n)
	case "follow_paths":
		n := 0
		for _, v := range facts {
			n += int(number(v.Fields["failures"]))
		}
		if n > 0 {
			return fmt.Sprintf("有 %d 次连接失败，打开网页时可能会卡一下。", n)
		}
		return "参考线路测试均正常连通。"
	case "queue_health":
		if usableMobileSummary(r.LocalAuthoritative.Summary) {
			return r.LocalAuthoritative.Summary
		}
		for _, v := range facts {
			if number(v.Fields["drops_delta"]) > 0 {
				return "路由器队列出现丢包，通话或游戏可能卡顿。"
			}
		}
		if v, ok := f["max_temp_c"]; ok {
			return fmt.Sprintf("路由器运行平稳，最高温度约 %.1f °C。", number(v))
		}
	case "window_compare":
		var most float64
		var name string
		for _, v := range facts {
			key, _ := v.Fields["code"].(string)
			if key != "Game" && key != "Direct" && key != "Proxy" {
				continue
			}
			n := number(v.Fields["up_bytes"]) + number(v.Fields["down_bytes"])
			if n > most {
				name, most = key, n
			}
		}
		if most > 0 {
			return name + " 网段用的流量最多，约 " + friendlyBytes(most) + "。"
		}
	case "explain_route":
		line := "国内参考线路"
		if f["path_kind"] == "overseas" {
			line = "境外参考线路"
		}
		if n := number(f["failures"]); n > 0 {
			return fmt.Sprintf("%s连续 %.0f 次探测超时，访问对应网站可能打不开或明显卡顿。", line, n)
		}
		if base, cur := number(f["baseline_ms"]), number(f["current_ms"]); base > 0 && cur > 0 {
			return fmt.Sprintf("%s近期中位延迟升至 %.0f ms，超过平时 %.0f ms 的两倍，访问对应网站或游戏可能变慢。", line, cur, base)
		}
		if base := number(f["baseline_ms"]); base > 0 {
			return fmt.Sprintf("%s近 5 分钟中位延迟超过平时 %.0f ms 的两倍，网页加载或联机可能变慢。", line, base)
		}
		return line + "响应变慢，建议对照另一条线路并检查宽带出口或代理节点。"
	case "explain_incident", "explain_upload", "explain_gap":
		switch f["rule"] {
		case "D01":
			return "第一次看到这台设备上网。如果不认识它，请核对家里的设备。"
		case "D02", "S02", "D02+S02":
			return "这台设备上传明显比平时多。建议先核对是否在云备份、同步照片或更新游戏。"
		case "S01", "D03":
			return "这台设备的连接记录值得核对，但暂时不能断定存在病毒或木马。"
		case "P01", "P02", "Q01":
			return "出口带宽或线路出现拥堵波动，上网或游戏可能会卡顿。"
		}
	}
	if usableMobileSummary(r.LocalAuthoritative.Summary) {
		return r.LocalAuthoritative.Summary
	}
	return "现有记录还不能给出明确结论。"
}
