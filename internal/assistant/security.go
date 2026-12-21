package assistant

import (
	"context"
	"fmt"
	"netmind/internal/rules"
	"time"
)

// Security questions use real observations only. Never infer compromise from a volume peak.
func (s *Service) securityCheck(ctx context.Context, req AskRequest, intent string) (*AssistantResult, error) {
	missing := func(text string) (*AssistantResult, error) {
		a := StructuredAnswer{Summary: text}
		return &AssistantResult{Intent: intent, AnalysisMode: "local", AnalysisLabel: "本地", DataOrigin: "live", DataOriginLabel: "实测数据", Answer: a, LocalAuthoritative: a, MobileSummary: text}, nil
	}
	if s.st == nil || (req.SourceName != "" && req.SourceName != "r4s-live") {
		return missing("没有可用的家庭网络记录，暂时无法判断。")
	}
	loc := s.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 28800)
	}
	now := s.nowFn().In(loc)
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc).Unix()
	end := now.Unix() + 1
	start, when := end-86400, "近24小时"
	switch {
	case req.StartUTCS > 0 && req.EndUTCS > 0:
		start, end, when = req.StartUTCS, req.EndUTCS, "这段时间"
	case containsAny(req.Question, "昨天", "昨日"):
		start, end, when = midnight-86400, midnight, "昨天"
	case containsAny(req.Question, "今天", "今日"):
		start, when = midnight, "今天"
	case containsAny(req.Question, "近七天", "最近七天", "过去七天", "一周", "7天"):
		start, when = end-7*86400, "近7天"
	case containsAny(req.Question, "十分钟", "10分钟", "刚才"):
		start, when = end-600, "近10分钟"
	case containsAny(req.Question, "一小时", "1小时", "现在"):
		start, when = end-3600, "近1小时"
	}
	counts, e := s.st.EventsBetween(ctx, "", start, end)
	if e != nil {
		return nil, e
	}
	rows, e := s.st.DeviceUsageBetween(ctx, start, end)
	if e != nil {
		return nil, e
	}
	uploads := counts["D02"]
	burst := counts["D03"] + counts["D04"] + counts["D05"]
	listed := counts["S01"]
	linked := counts["S02"] + counts["D02+S02"]
	facts := map[string]any{"devices_measured": len(rows)}
	var summary string
	if intent == "new_devices" {
		n := counts["D01"]
		facts["new_device_events"] = n
		if n == 0 && len(rows) == 0 {
			return missing(when + "没有设备记录，暂时无法判断。")
		}
		summary = when + "没有记录到新设备。"
		if n > 0 {
			summary = fmt.Sprintf("%s有%d次新设备接入记录。可以在事件里核对是否认识。", when, n)
		}
	} else {
		facts["unusual_uploads"] = uploads
		facts["destination_spikes"] = counts["D03"]
		facts["unfamiliar_target_events"] = counts["D04"]
		facts["repeated_target_events"] = counts["D05"]
		facts["risk_list_hits"] = listed
		facts["combined_alerts"] = linked
		facts["malware_confirmed"] = false
		facts["full_destination_visibility"] = false
		switch {
		case linked > 0:
			summary = when + "发现异常上传，同时有新的连接或风险提示。建议检查相关设备，暂不能确认是木马。"
		case listed > 0:
			summary = when + "出现了访问风险地址的记录。暂时不能确认是木马。"
		case uploads > 0:
			summary = when + "有设备上传量异常。先核对是否在备份或同步，仅凭上传量无法判断是否有木马。"
		case burst > 0:
			summary = when + "有设备连接了新地址或反复访问同一地址。这些记录不足以判断是否有木马。"
		case len(rows) == 0:
			return missing(when + "缺少设备流量记录，无法判断是否有木马。")
		default:
			summary = when + "没有记录到可疑流量告警。仅凭路由器记录不能排除木马。"
		}
	}
	a := StructuredAnswer{Summary: summary, EvidenceIDs: []string{"E1"}, Limitations: "仅统计已记录的告警，未覆盖所有目标和设备上的应用。", NextCheck: "在事件里查看相关设备和时间。"}
	payload := SanitizedPayload{Source: "live", Intent: intent, WindowMin: int((end - start + 59) / 60), Subject: "GATEWAY", Facts: []SanitizedFact{{ID: "E1", Fields: facts}}}
	prompt := systemPromptAsk + " 只依据告警数量判断，不得宣称已中毒或已排除木马。没有告警不代表已扫描设备。新设备接入本身不等于入侵。next_check 给一句具体建议。"
	res, e := s.executeWithPolicy(ctx, execParams{endpoint: "/api/v1/assistant/ask", intent: intent, payload: payload, systemPrompt: prompt, localAns: a, forbidMalwareClaim: true, toolCallsUsed: 2, useCloud: req.UseCloud, previewOnly: req.PreviewOnly, evidenceDetails: []rules.EvidenceItem{{ID: "E1", Kind: intent, Summary: summary, Fields: facts}}})
	if res != nil {
		// Use cloud explanation when it is safe and relevant to the security question;
		// only fall back to the local summary if cloud output is unsafe or completely off-topic.
		polished, safe := polishCloudSummary(res.Answer.Summary)
		cloudOK := res.AnalysisMode == "cloud" && safe &&
			containsAny(polished, "告警", "可疑", "木马", "异常", "风险", "新设备", "入侵", "安全", "正常", "设备", "连接", "威胁", "代理", "节点")
		if cloudOK {
			txt := polished
			if intent == "security_check" && (linked+uploads+listed+burst) == 0 && !containsAny(txt, "不能排除", "无法排除", "不代表", "局限", "边界") {
				txt += " 仅凭路由器记录不能排除木马。"
			}
			res.Answer.Summary = txt
			res.MobileSummary = txt
		} else {
			res.Answer.Summary = summary
			res.MobileSummary = summary
		}
		res.Window = &Window{start, end, ""}
	}
	return res, e
}
