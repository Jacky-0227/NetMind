package assistant

import (
	"context"
	"errors"
	"fmt"
	"netmind/internal/rules"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Window struct {
	Start, End int64
	Tag        string
}

var followPattern = regexp.MustCompile("^follow/([0-9]{10})/([0-9]{10})/([a-f0-9]{12}|-)/(devices|events|paths|wan)$")

// Only numeric facts and fixed categories leave the gateway. Device aliases and event IDs never enter the model payload.
func (s *Service) follow(ctx context.Context, req AskRequest, q string) (*AssistantResult, error) {
	parts := followPattern.FindStringSubmatch(q)
	if len(parts) != 5 || s.st == nil {
		return nil, errors.New("缺少有效时段或数据库")
	}
	start, _ := strconv.ParseInt(parts[1], 10, 64)
	end, _ := strconv.ParseInt(parts[2], 10, 64)
	if end <= start || end-start > 7*86400 || end > s.nowFn().Unix()+60 {
		return nil, errors.New("时段超出范围")
	}
	tag := parts[3]
	if tag == "-" {
		tag = ""
	}
	loc := s.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 28800)
	}
	stamp := func(t int64) string { return time.Unix(t, 0).In(loc).Format("01-02 15:04") }
	title := stamp(start) + " 至 " + stamp(end)
	var lines []string
	var facts []SanitizedFact
	var evidence []rules.EvidenceItem
	add := func(line string, fields map[string]any) {
		id := fmt.Sprintf("E%d", len(facts)+1)
		lines = append(lines, line)
		facts = append(facts, SanitizedFact{ID: id, Fields: fields})
		evidence = append(evidence, rules.EvidenceItem{ID: id, Kind: parts[4], Summary: line, Fields: fields})
	}
	switch parts[4] {
	case "devices":
		rows, e := s.st.DeviceUsageBetween(ctx, start, end)
		if e != nil {
			return nil, e
		}
		for _, v := range rows {
			if tag != "" && tag != v.Tag {
				continue
			}
			add(fmt.Sprintf("%s（%s）上行 %.2f MiB、下行 %.2f MiB，计量 %.1f 分钟", v.Tag, v.Zone, float64(v.Up)/1048576, float64(v.Down)/1048576, float64(v.Sec)/60), map[string]any{"rank": len(facts) + 1, "upload_mib": float64(v.Up) / 1048576, "download_mib": float64(v.Down) / 1048576, "valid_seconds": v.Sec})
			if len(lines) == 5 {
				break
			}
		}
	case "events":
		counts, e := s.st.EventsBetween(ctx, tag, start, end)
		if e != nil {
			return nil, e
		}
		keys := make([]string, 0, len(counts))
		for rule := range counts {
			keys = append(keys, rule)
		}
		sort.Strings(keys)
		for _, rule := range keys {
			code := "other"
			switch rule {
			case "D01", "D02", "D03", "H01", "H02", "P01", "P02", "S01", "S02", "Q01", "Q02", "D02+S02":
				code = rule
			}
			add(fmt.Sprintf("%s 共 %d 条", rule, counts[rule]), map[string]any{"rule": code, "count": counts[rule]})
		}
	case "paths":
		rows, e := s.st.ProbeRange(ctx, start, end)
		if e != nil {
			return nil, e
		}
		for _, name := range []string{"国内 HTTPS", "境外 HTTPS"} {
			var ms []int64
			fails := 0
			for _, v := range rows {
				if v.Path != name {
					continue
				}
				if v.MS >= 0 {
					ms = append(ms, v.MS)
				} else {
					fails++
				}
			}
			if len(ms)+fails == 0 {
				continue
			}
			fields := map[string]any{"gateway_path": name, "success": len(ms), "failures": fails}
			t := fmt.Sprintf("网关 %s 成功 %d 次、失败 %d 次", name, len(ms), fails)
			if len(ms) > 0 {
				sort.Slice(ms, func(i, j int) bool { return ms[i] < ms[j] })
				fields["median_ms"] = float64(ms[(len(ms)-1)/2]+ms[len(ms)/2]) / 2
				fields["p95_ms"] = ms[(len(ms)*95-1)/100]
				t += fmt.Sprintf("，中位 %.1f ms，P95 %d ms", float64(ms[(len(ms)-1)/2]+ms[len(ms)/2])/2, ms[(len(ms)*95-1)/100])
			}
			add(t, fields)
		}
	case "wan":
		rows, e := s.st.QueryMinuteRollupsRange(ctx, "r4s-live", "eth0", start, end-1, 10081)
		if e != nil {
			return nil, e
		}
		var up, down, sec float64
		for _, v := range rows {
			if v.UpBytes != nil && v.DownBytes != nil {
				up += *v.UpBytes
				down += *v.DownBytes
				sec += min(v.ValidS, 60)
			}
		}
		if sec > 0 {
			add(fmt.Sprintf("全屋 WAN 上行 %.2f MiB、下行 %.2f MiB，时段覆盖 %.1f%%", up/1048576, down/1048576, min(100., 100*sec/float64(end-start))), map[string]any{"upload_mib": up / 1048576, "download_mib": down / 1048576, "valid_seconds": sec})
		}
	}
	w := &Window{start, end, tag}
	intent := "follow_" + parts[4]
	if len(facts) == 0 {
		a := StructuredAnswer{Summary: title + " 暂无记录。"}
		return &AssistantResult{Window: w, Intent: intent, Answer: a, LocalAuthoritative: a, DataOrigin: "live", DataOriginLabel: "实测数据", AnalysisMode: "local", AnalysisLabel: "本地", CloudBlockReason: "暂无记录"}, nil
	}
	a := StructuredAnswer{Summary: title + "，" + strings.Join(lines, "。") + "。", Limitations: "最近五分钟可能未入库。线路与 WAN 数据来自网关。", NextCheck: "对照同一时段的其他指标。"}
	for _, fact := range facts {
		a.EvidenceIDs = append(a.EvidenceIDs, fact.ID)
	}
	res, err := s.executeWithPolicy(ctx, execParams{
		endpoint: "/api/v1/assistant/ask", intent: intent, systemPrompt: systemPromptAsk,
		payload:         SanitizedPayload{Source: "live", Intent: intent, Subject: "A", WindowMin: int((end - start + 59) / 60), Facts: facts},
		evidenceDetails: evidence, localAns: a, useCloud: req.UseCloud, previewOnly: req.PreviewOnly, toolCallsUsed: 1,
	})
	if res != nil {
		res.Window = w
		if parts[4] == "devices" || parts[4] == "events" {
			res.LocalDevice = s.deviceLabel(ctx, w.Tag)
		}
	}
	return res, err
}
