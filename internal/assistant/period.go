package assistant

import (
	"context"
	"fmt"
	"netmind/internal/rules"
	"time"
)

func (s *Service) periodSummary(ctx context.Context, req AskRequest, intent string) (*AssistantResult, error) {
	loc := s.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 28800)
	}
	now := s.nowFn().In(loc)
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	start, end := midnight.Unix(), now.Unix()
	name := "今天"
	switch {
	case containsAny(req.Question, "昨天", "昨日"):
		name = "昨天"
		end = start
		start -= 86400
	case containsAny(req.Question, "七天", "周报"):
		name = "近七天"
		start = end - 7*86400
	case containsAny(req.Question, "24"):
		name = "最近 24 小时"
		start = end - 86400
	}
	w := &Window{start, end, ""}
	fields := map[string]any{}
	text := ""
	scope := "WAN"
	limitation := "仅使用已提交的实测数据。最新约五分钟可能未写入；缺采不作零流量。"
	if intent == "who_uploaded" {
		scope = "A"
		intent = "device_period"
		rows, err := s.st.DeviceUsageBetween(ctx, start, end)
		if err != nil {
			return nil, err
		}
		if len(rows) > 0 {
			t := rows[0]
			w.Tag = t.Tag
			text = fmt.Sprintf("%s有 %d 个代号的计量数据。已观察设备中 %s 的网段上行最多，%.2f MiB，有效 %.1f 分钟。", name, len(rows), t.Tag, float64(t.Up)/1048576, float64(t.Sec)/60)
			fields["top_upload_bytes"] = t.Up
			fields["valid_seconds"] = t.Sec
			fields["devices"] = len(rows)
			if c, ok := ctx.Value(conversationKey{}).(conversation); ok && c.vault != nil {
				fields["top_device"] = c.vault.RegisterDevice(t.Tag, s.deviceLabel(ctx, t.Tag))
				topList := make([]map[string]any, 0, min(len(rows), 5))
				for i := 0; i < len(rows) && i < 5; i++ {
					r := rows[i]
					topList = append(topList, map[string]any{
						"id":          c.vault.RegisterDevice(r.Tag, s.deviceLabel(ctx, r.Tag)),
						"zone":        r.Zone,
						"upload_mb":   round2(float64(r.Up) / 1e6),
						"download_mb": round2(float64(r.Down) / 1e6),
					})
				}
				fields["top_devices"] = topList
			}
		}
		limitation += "包含内网访问，不同终端的覆盖时长可能不同。"
	} else {
		intent = "wan_period"
		rows, err := s.st.QueryMinuteRollupsRange(ctx, "r4s-live", "eth0", start, end-1, 10081)
		if err != nil {
			return nil, err
		}
		var up, down, sec, peak float64
		var at int64
		for _, m := range rows {
			if m.DownBytes == nil || m.UpBytes == nil {
				continue
			}
			up += *m.UpBytes
			down += *m.DownBytes
			sec += min(m.ValidS, 60)
			if m.EligibleForPeak && m.UpKbps != nil && (*m.UpKbps > peak || at == 0) {
				peak = *m.UpKbps
				at = m.MinuteUTCS
			}
		}
		if sec > 0 {
			coverage := min(100., sec*100/float64(max(1, end-start)))
			text = fmt.Sprintf("%s WAN 已记录下行 %.2f MiB、上行 %.2f MiB，窗口覆盖 %.1f%%。", name, down/1048576, up/1048576, coverage)
			fields["down_mib"] = round2(down / 1048576)
			fields["up_mib"] = round2(up / 1048576)
			fields["coverage_pct"] = round2(coverage)
			if at > 0 {
				text += fmt.Sprintf("有效分钟中上行最高为 %s，%.2f kbit/s。", time.Unix(at, 0).In(loc).Format("01-02 15:04"), peak)
				fields["peak_up_kbps"] = round2(peak)
			}
		}
	}
	if text == "" {
		text = name + "没有可用的已落盘记录，无法回答。"
		return &AssistantResult{Intent: intent, DataOrigin: "live", DataOriginLabel: "实测数据", AnalysisMode: "local", AnalysisLabel: "本地摘要", Answer: StructuredAnswer{Summary: text, Limitations: limitation}, CloudBlockReason: "无有效证据，不调用模型。"}, nil
	}
	facts := []SanitizedFact{{ID: "E1", Fields: fields}}
	result, err := s.executeWithPolicy(ctx, execParams{endpoint: "/api/v1/assistant/ask", intent: intent, systemPrompt: systemPromptAsk, payload: SanitizedPayload{Source: "live", Subject: scope, Intent: intent, WindowMin: int((end - start) / 60), Facts: facts}, evidenceDetails: []rules.EvidenceItem{{ID: "E1", Kind: intent, Fields: fields, Summary: text}}, localAns: StructuredAnswer{Summary: text, EvidenceIDs: []string{"E1"}, NextCheck: "对照历史页的覆盖率和缺口。", Limitations: limitation}, useCloud: req.UseCloud, previewOnly: req.PreviewOnly, toolCallsUsed: 1})
	if result != nil {
		result.Window = w
		result.LocalDevice = s.deviceLabel(ctx, w.Tag)
	}
	return result, err
}
