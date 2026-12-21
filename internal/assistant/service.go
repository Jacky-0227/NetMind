package assistant

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"netmind/internal/config"
	"netmind/internal/metrics"
	"netmind/internal/rules"
	"netmind/internal/store"
	"netmind/internal/threat"
)

const (
	MaxQueryDays    = 31
	MaxToolRows     = 100
	MaxToolCalls    = 4
	systemPromptAsk = `你是 NetMind 家庭网络只读分析助手。你将收到一段已脱敏的 JSON 事实摘要（含 intent 与 facts）。
请像懂网络的私人管家一样用自然、直接、易懂的简体中文回答：
- summary：先直接回答 intent 对应的问题，给出最关键的真实数字（2-4 句，约 40-180 字）。使用日常单位（MB、GB、%、°C、ms、KB/s、MB/s、CPU），禁止出现内部编号或生硬术语（如 E1、MiB、GiB、kbit/s、eth0、overlimits、覆盖率、采样窗口、自然分钟）。
- 若 facts 里有性能与设备/安全告警关联线索，请清楚点出因果关系，不要顾左右而言他。
1. 仅返回单个合法 JSON 对象，禁止输出 Markdown 代码块或任何额外文本。
2. JSON 必须且只能包含字段：
   - "summary": string（清晰直接的结论，数字严格依据 facts）
   - "evidence_ids": string[]（只能引用输入 facts 中真实存在的 id，如 ["E1","E2"]，禁止捏造）
   - "alternatives": string[]（1-3 条合理其他解释或延伸排查方向）
   - "next_check": string（1 条具体可执行的下一步建议，不给修改路由器配置的命令）
   - "limitations": string（简明说明观测边界）
3. 严禁凭全屋总量猜测具体设备、手机或 App；严禁编造输入中未提供的 IP、域名或故障原因；严禁给出修改路由器配置的命令。`

	systemPromptExplain = `你是 NetMind 家庭网络安全与网络事件解读助手。你将收到一段已脱敏的事件 JSON 事实。
请用自然、清晰、面向普通家庭用户的简体中文解释事件发生了什么、可能的影响及排查建议：
- summary：先说清发生了什么、涉及的数量或倍数和潜在影响（2-3 句，约 40-150 字），使用 MB/GB/% 等日常单位，不写内部编号（E1、MiB、eth0、字段名）。
1. 仅返回单个合法 JSON 对象，禁止输出 Markdown 代码块或任何额外文本。
2. JSON 必须且只能包含字段：
   - "summary": string（准确复述观测事实与倍数，不得夸大）
   - "evidence_ids": string[]（只能引用输入 facts 中真实存在的 id，禁止捏造）
   - "alternatives": string[]（2-3 条常见正常解释，如云同步、系统备份、应用更新）
   - "next_check": string（1 条具体可验证的人工核查建议，不建议自动封禁）
   - "limitations": string（说明当未记录目标字节时无法断言上传去向，且不能仅凭告警断定已中毒）
3. 若输入中 malware_confirmed=false 或 destination_bytes_known=false，严禁断言“已感染”“确认为木马”或“确定已外泄给新目标”。`
)

type StructuredAnswer struct {
	LocalLookup  string   `json:"local_lookup,omitempty"`
	Summary      string   `json:"summary"`
	EvidenceIDs  []string `json:"evidence_ids"`
	Alternatives []string `json:"alternatives"`
	NextCheck    string   `json:"next_check"`
	Limitations  string   `json:"limitations"`
}

type AskRequest struct {
	PreviousJob string `json:"previous_job,omitempty"`
	IncidentID  string `json:"incident_id,omitempty"`
	previous    *AssistantResult
	Question    string `json:"question"`
	Language    string `json:"lang,omitempty"`
	SourceName  string `json:"source_name,omitempty"`
	SourceKind  string `json:"source_kind,omitempty"`
	StartUTCS   int64  `json:"start_utc_s,omitempty"`
	EndUTCS     int64  `json:"end_utc_s,omitempty"`
	UseCloud    bool   `json:"use_cloud"`
	PreviewOnly bool   `json:"preview_only"`
}

type ExplainRequest struct {
	previous    *AssistantResult
	IncidentID  string `json:"incident_id"`
	Question    string `json:"question,omitempty"`
	Language    string `json:"lang,omitempty"`
	UseCloud    bool   `json:"use_cloud"`
	PreviewOnly bool   `json:"preview_only"`
}

type AssistantResult struct {
	MobileSummary      string               `json:"mobile_summary,omitempty"`
	LocalDevice        string               `json:"local_device,omitempty"`
	Window             *Window              `json:"window,omitempty"`
	Endpoint           string               `json:"endpoint"`
	Intent             string               `json:"intent"`
	DataOrigin         string               `json:"data_origin"`       // "live" or "synthetic" (ALWAYS server-side determined!)
	DataOriginLabel    string               `json:"data_origin_label"` // "实测数据" or "模拟数据"
	AnalysisMode       string               `json:"analysis_mode"`     // "cloud", "local", "local_fallback", "preview"
	AnalysisLabel      string               `json:"analysis_label"`    // "云端分析" or "本地摘要"
	Cached             bool                 `json:"cached"`
	Model              string               `json:"model,omitempty"`
	Provider           string               `json:"provider,omitempty"`
	RequestID          string               `json:"request_id,omitempty"`
	FallbackReason     string               `json:"fallback_reason,omitempty"`
	ErrorCategory      string               `json:"error_category,omitempty"`
	Answer             StructuredAnswer     `json:"answer"`
	LocalAuthoritative StructuredAnswer     `json:"local_authoritative"`
	EvidenceDetails    []rules.EvidenceItem `json:"evidence_details"`
	SanitizedPreview   SanitizedPayload     `json:"sanitized_preview"`
	EstimatedCost      float64              `json:"estimated_cost"`
	Currency           string               `json:"currency"`
	CloudPermitted     bool                 `json:"cloud_permitted"`
	CloudBlockReason   string               `json:"cloud_block_reason,omitempty"`
	Usage              *ProviderUsage       `json:"usage,omitempty"`
	SettledCost        *float64             `json:"settled_cost,omitempty"`
	SuggestedPrompts   []string             `json:"suggested_prompts,omitempty"`
	ToolCallsUsed      int                  `json:"tool_calls_used"`
}

type StatusResponse struct {
	Unlimited          bool                 `json:"unlimited"`
	Provider           string               `json:"provider"`
	Model              string               `json:"model"`
	Mode               string               `json:"mode"`
	AllowLiveSummaries bool                 `json:"allow_live_summaries"`
	KeyConfigured      bool                 `json:"key_configured"`
	KeyError           string               `json:"key_error,omitempty"`
	PricingValid       bool                 `json:"pricing_valid"`
	Currency           string               `json:"currency"`
	PriceInputUncached float64              `json:"price_input_uncached"`
	PriceInputCached   float64              `json:"price_input_cached"`
	PriceOutput        float64              `json:"price_output"`
	PriceEffectiveDate string               `json:"price_effective_date"`
	DailyLimit         int                  `json:"daily_limit"`
	MonthlyBudget      float64              `json:"monthly_budget"`
	MaxOutputTokens    int                  `json:"max_output_tokens"`
	TimeoutSeconds     int                  `json:"timeout_seconds"`
	Usage              store.AIUsageSummary `json:"usage"`
}

type Service struct {
	TargetMatches   func([]string) (int, bool)
	DeviceLabels    func(context.Context) map[string]string
	DeviceLeader    func() (int64, int64, int, string)
	PathLabel       func(string) string
	LiveSnapshot    func(context.Context) LiveContext
	ForensicContext func(context.Context, store.IncidentRow) map[string]any
	cfg             config.Config
	st            *store.Store
	ring          *metrics.RingBuffer
	provider      Provider
	nowFn         func() time.Time
	clockSyncedFn func() bool
	dbHealthyFn   func() (bool, string)
}

func NewService(cfg config.Config, st *store.Store, prov Provider) *Service {
	if prov == nil {
		if (cfg.AI.Provider == "openai_compatible" || cfg.AI.Provider == "deepseek_chat") && cfg.AI.Mode != "off" {
			ep := strings.TrimSpace(cfg.AI.BaseURL)
			if ep == "" {
				ep = OfficialDeepSeekChatURL
			}
			prov = NewDeepSeekProviderWithEndpoint(ep, cfg.AI.ReadAPIKey, time.Duration(cfg.AI.TimeoutSeconds)*time.Second)
		} else {
			prov = OfflineProvider{}
		}
	}
	return &Service{
		cfg:      cfg,
		st:       st,
		provider: prov,
		nowFn:    time.Now,
	}
}

func (s *Service) SetRingBuffer(r *metrics.RingBuffer) {
	s.ring = r
}

func (s *Service) SetClockSyncedFunc(fn func() bool) {
	s.clockSyncedFn = fn
}

func (s *Service) SetDBHealthyFunc(fn func() (bool, string)) {
	s.dbHealthyFn = fn
}

func (s *Service) SetStore(st *store.Store) {
	s.st = st
}

func (s *Service) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		s.nowFn = fn
	}
}

func (s *Service) Status(ctx context.Context) (StatusResponse, error) {
	nowHK := s.nowFn().In(s.cfg.Location)
	hkDate := nowHK.Format("2006-01-02")
	hkMonth := nowHK.Format("2006-01")
	var usage store.AIUsageSummary
	if s.st != nil {
		var err error
		usage, err = s.st.GetAIUsageSummary(ctx, hkDate, hkMonth, 25)
		if err != nil {
			return StatusResponse{}, err
		}
	} else {
		usage = store.AIUsageSummary{HKDate: hkDate, HKMonth: hkMonth}
	}
	keyOK := false
	keyErr := ""
	if s.cfg.AI.Provider == "offline" || s.cfg.AI.Mode == "off" {
		keyOK = false
		keyErr = "已设为离线或关闭云端模式"
	} else if _, err := s.cfg.AI.ReadAPIKey(); err != nil {
		keyOK = false
		keyErr = "未检测到有效后端密钥文件"
	} else {
		keyOK = true
	}

	return StatusResponse{
		Provider:           s.cfg.AI.Provider,
		Model:              s.cfg.AI.Model,
		Mode:               s.cfg.AI.Mode,
		AllowLiveSummaries: s.cfg.AI.AllowLiveSummaries,
		KeyConfigured:      keyOK,
		KeyError:           keyErr,
		PricingValid:       s.cfg.AI.PricingValid(),
		Currency:           s.cfg.AI.Currency,
		PriceInputUncached: s.cfg.AI.PriceInputUncached,
		PriceInputCached:   s.cfg.AI.PriceInputCached,
		PriceOutput:        s.cfg.AI.PriceOutput,
		PriceEffectiveDate: s.cfg.AI.PriceEffectiveDate,
		Unlimited:          s.cfg.AI.Unlimited,
		DailyLimit:         s.cfg.AI.DailyRequests,
		MonthlyBudget:      s.cfg.AI.MonthlyBudget,
		MaxOutputTokens:    s.cfg.AI.MaxOutputTokens,
		TimeoutSeconds:     s.cfg.AI.TimeoutSeconds,
		Usage:              usage,
	}, nil
}

// ClassifyIntent deterministically maps free text to bounded intents locally.
func wantEnglish(lang, question string) bool {
	l := strings.ToLower(strings.TrimSpace(lang))
	if strings.HasPrefix(l, "en") {
		return true
	}
	if strings.HasPrefix(l, "zh") {
		return false
	}
	// Auto-detect: if question contains Latin letters and zero CJK characters, answer in English.
	hasLatin := false
	for _, r := range question {
		if r >= 0x4E00 && r <= 0x9FFF {
			return false
		}
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLatin = true
		}
	}
	return hasLatin
}

// Raw user text is NEVER forwarded to any external model.
func ClassifyIntent(question string) string {
	q := strings.ToLower(strings.TrimSpace(question))
	if q == "" {
		return "router_overview"
	}
	switch {
	case (containsAny(q, "异常", "奇怪", "不正常", "不对劲", "有问题", "危险", "被攻击", "泄露", "窃取", "偷跑", "偷传") && containsAny(q, "流量", "上传", "联网", "连接", "设备")) || containsAny(q, "安全吗", "有毒", "钓鱼", "被控", "外泄", "被入侵", "后门", "木马", "可疑", "中毒", "病毒", "恶意", "异常流量", "流量异常", "异常上传", "上传异常", "挖矿", "入侵", "盗号", "被黑", "安全隐患", "网络安全", "有风险", "安全风险", "勒索", "中招", "trojan", "malware", "spyware", "suspicious", "threat", "security", "hacked", "virus", "backdoor"):
		return "security_check"
	case containsAny(q, "陌生人", "有人连", "谁在用我家", "蹭网", "陌生设备", "新设备", "谁连", "谁接入", "new device", "unknown device", "stranger"):
		return "new_devices"
	case containsAny(q, "延迟", "高延迟", "卡顿", "很卡", "好卡", "卡吗", "为什么卡", "怎么这么卡", "xbox", "ps5", "打游戏", "游戏卡", "掉线", "变慢", "很慢", "网慢", "网速慢", "网络卡", "网络慢", "ping", "lag", "latency", "slow", "packet loss"):
		return "diagnose_lag"
	case containsAny(q, "队列", "cake", "积压", "overlimit", "backlog", "整形", "queue", "qdisc"):
		return "queue_health"
	case containsAny(q, "内存", "ram", "运存", "memory"):
		return "memory_status"
	case containsAny(q, "温度", "发热", "热不热", "烫", "散热", "temp", "thermal"):
		return "temp_status"
	case containsAny(q, "cpu", "处理器", "忙不忙", "路由器忙", "负载", "load"):
		return "cpu_status"
	case containsAny(q, "磁盘", "硬盘", "空间", "存储", "sd卡", "sd 卡", "tf卡", "数据库多大", "容量", "storage", "disk", "free space"):
		return "storage_status"
	case containsAny(q, "运行多久", "开机多久", "运行了多久", "重启过", "开机时间", "在线多久", "运行时长", "uptime"):
		return "uptime_status"
	case containsAny(q, "连接数", "conntrack", "并发连接", "connections"):
		return "conntrack_status"
	case containsAny(q, "现在网速", "实时网速", "当前网速", "当前速度", "现在速度", "网速多少", "现在多快", "实时流量", "当前流量", "实时速率", "网速", "speed", "throughput", "bandwidth"):
		return "current_speed"
	case containsAny(q, "几台设备", "多少设备", "多少台", "几个设备", "在线设备", "连了几台", "设备数", "谁在线", "哪些设备", "online", "how many devices"):
		return "online_devices"
	case containsAny(q, "丢包"):
		return "diagnose_lag"
	case containsAny(q, "谁在传", "哪台在传", "谁上传", "谁在用网", "谁用的流量", "谁用了", "设备排行", "设备流量", "谁在上传", "哪个设备", "哪台设备", "哪台手机", "哪个app", "哪个应用", "谁占", "who", "device"):
		return "who_uploaded"
	case containsAny(q, "缺采", "缺口", "覆盖", "完整", "断采", "h01", "gap", "coverage"):
		return "coverage_gaps"
	case containsAny(q, "对比", "网段", "vlan", "proxy", "direct", "game", "区别", "比较", "compare"):
		return "window_compare"
	case containsAny(q, "下行最高", "下载最高", "下载最多", "peak down", "download"):
		return "peak_download"
	case containsAny(q, "峰值", "最高", "哪一分钟", "哪一段", "上传最多", "peak"):
		return "peak_upload"
	case containsAny(q, "周报", "流量", "用量", "用了多少", "下载了多少", "上传了多少", "usage", "weekly", "data used", "traffic"):
		return "usage"
	case containsAny(q, "整体", "路由器怎么样", "路由器状态", "现在正常吗", "网络正常吗", "网络状况", "网络怎么样", "运行状态", "系统状态", "概况", "总览", "状态怎么样", "健康", "还好吗", "没事吧", "日报", "报告", "总结", "正常吗", "health", "healthy", "overview", "status", "summary", "report"):
		return "router_overview"
	case containsAny(q, "上行", "上传", "wan", "upload"):
		return "peak_upload"
	default:
		return "unknown"
	}
}

func SupportedQuestions() []string {
	return []string{
		"今天整体正常吗？",
		"目前内存占用多少？",
		"为什么打游戏延迟高或卡顿？",
		"有没有可疑流量？",
		"现在有几台设备在线？",
		"谁在上传？",
		"今天用了多少流量？",
	}
}

type englishCtxKey struct{}

func withEnglishReply(ctx context.Context, en bool) context.Context {
	return context.WithValue(ctx, englishCtxKey{}, en)
}

func isEnglishReply(ctx context.Context) bool {
	v, _ := ctx.Value(englishCtxKey{}).(bool)
	return v
}

// Ask handles POST /api/v1/assistant/ask with bounded local queries, privacy preview,
// strict live-summary gate, atomic budget, and automatic local fallback.
func (s *Service) Ask(ctx context.Context, req AskRequest) (*AssistantResult, error) {
	if req.IncidentID != "" && !strings.HasPrefix(req.Question, "follow/") {
		return s.ExplainIncident(ctx, ExplainRequest{IncidentID: req.IncidentID, Question: req.Question, Language: req.Language, UseCloud: req.UseCloud, PreviewOnly: req.PreviewOnly, previous: req.previous})
	}
	ctx = withEnglishReply(ctx, wantEnglish(req.Language, req.Question))
	if (req.UseCloud || req.PreviewOnly) && !strings.HasPrefix(req.Question, "follow/") && (req.SourceName == "" || req.SourceName == "r4s-live" || req.SourceName == "openwrt-live") {
		ctx = s.withConversation(ctx, req.Question, req.previous)
	}
	r, err := s.ask(ctx, req)
	if r != nil && r.MobileSummary == "" {
		r.MobileSummary = mobileSummary(r)
	}
	return r, err
}
func (s *Service) ask(ctx context.Context, req AskRequest) (*AssistantResult, error) {
	if req.StartUTCS > 0 && req.EndUTCS > 0 {
		if req.EndUTCS < req.StartUTCS {
			return nil, errors.New("end_utc_s must be >= start_utc_s")
		}
		if req.EndUTCS-req.StartUTCS > MaxQueryDays*86400 {
			return nil, fmt.Errorf("单次查询跨度不能超过 %d 天", MaxQueryDays)
		}
	}

	if strings.HasPrefix(req.Question, "follow/") {
		return s.follow(ctx, req, req.Question)
	}
	intent := ClassifyIntent(req.Question)
	if intent == "security_check" || intent == "new_devices" {
		return s.securityCheck(ctx, req, intent)
	}
	if (intent == "usage" || (intent == "who_uploaded" || intent == "peak_upload") && containsAny(req.Question, "今天", "昨日", "昨天", "近七天", "过去七天", "最近24小时", "最近 24 小时", "今日")) && s.st != nil && (req.SourceName == "" || req.SourceName == "r4s-live") && req.StartUTCS == 0 && req.EndUTCS == 0 {
		return s.periodSummary(ctx, req, intent)
	}
	if s.st != nil && (req.SourceName == "" || req.SourceName == "r4s-live") && containsAny(req.Question, "近期事件", "有什么告警", "最近事件", "路径对比", "路径比较", "线路对比", "同窗事件", "路径延迟", "线路延迟") {
		end := s.nowFn().Unix()
		what := "paths"
		if containsAny(req.Question, "事件", "告警") {
			what = "events"
		}
		return s.follow(ctx, req, fmt.Sprintf("follow/%d/%d/-/%s", end-86400, end, what))
	}
	// Direct focused live router status & correlated performance+security diagnosis.
	switch intent {
	case "memory_status", "temp_status", "cpu_status", "storage_status", "uptime_status", "current_speed", "online_devices", "conntrack_status", "diagnose_lag", "router_overview":
		if (req.SourceName == "" || req.SourceName == "r4s-live") && req.StartUTCS == 0 && req.EndUTCS == 0 {
			if res, err := s.askFocusedLive(ctx, req, intent); err != nil || res != nil {
				return res, err
			}
		}
	}
	if intent == "who_uploaded" && (req.SourceName == "" || req.SourceName == "r4s-live") && s.DeviceLeader != nil && req.StartUTCS == 0 && req.EndUTCS == 0 && !containsAny(req.Question, "app", "App", "应用", "昨", "小时", "分钟", "今天") {
		up, dt, n, tag := s.DeviceLeader()
		if up > 0 && dt > 0 {
			text := fmt.Sprintf("最近 %d 秒，已计量的 %d 台终端中，设备 %s 的网段上行最多，约 %.2f KiB（E1）。", dt, n, tag, float64(up)/1024)
			fields := map[string]any{"observed_devices": n, "interval_seconds": dt, "top_upload_bytes": up}
			res, e := s.executeWithPolicy(ctx, execParams{endpoint: "/api/v1/assistant/ask", intent: intent, systemPrompt: systemPromptAsk, payload: SanitizedPayload{Source: "live", Intent: "device_upload", Subject: "A", Facts: []SanitizedFact{{ID: "E1", Fields: fields}}}, evidenceDetails: []rules.EvidenceItem{{ID: "E1", Kind: "device", Fields: fields, Summary: text}}, localAns: StructuredAnswer{Summary: text, EvidenceIDs: []string{"E1"}, Alternatives: []string{"同步、局域网访问、网关管理均可产生上传。"}, Limitations: "仅覆盖连续匹配的 IPv4 终端，不能确认公网去向。", NextCheck: "对照设备页的代号和代理活动。"}, useCloud: req.UseCloud, previewOnly: req.PreviewOnly, toolCallsUsed: 1})
			if res != nil {
				res.LocalDevice = s.deviceLabel(ctx, tag)
			}
			return res, e
		}
	}
	if intent == "unknown" {
		return s.openQuestion(ctx, req)
	}

	// Prefer live RAM ring buffer if populated and caller didn't explicitly choose another dataset.
	if s.ring != nil && s.ring.HasData() && (req.SourceName == "" || req.SourceName == "r4s-live") {
		if req.StartUTCS == 0 && containsAny(req.Question, "十分钟", "10分钟", "10 分钟") {
			req.EndUTCS = s.nowFn().Unix()
			req.StartUTCS = req.EndUTCS - 600
		}
		rep := s.ring.ReportWindow(s.cfg.Location, req.StartUTCS, req.EndUTCS)
		payload, evDetails, localAns := buildAskEvidence(intent, rep, req.StartUTCS, req.EndUTCS, s.cfg.Location)
		payload.Source = "live"
		return s.executeWithPolicy(ctx, execParams{
			endpoint:        "/api/v1/assistant/ask",
			intent:          intent,
			isSynthetic:     false,
			systemPrompt:    systemPromptAsk,
			payload:         payload,
			evidenceDetails: evDetails,
			localAns:        localAns,
			useCloud:        req.UseCloud,
			previewOnly:     req.PreviewOnly,
			toolCallsUsed:   1,
		})
	}

	// Locate target live dataset in SQLite (never mix synthetic into live Q&A).
	if s.st == nil {
		localAns := StructuredAnswer{
			Summary:      "当前处于降级内存模式且尚无足够采样数据，暂无法查询历史统计。",
			EvidenceIDs:  []string{},
			Alternatives: []string{"等待本机 10 秒采样累积或检查 /opt 挂载状态。"},
			NextCheck:    "在服务状态页检查 /opt 存储挂载与读写状态。",
			Limitations:  "数据库不可用期间已禁用付费云端请求。",
		}
		return &AssistantResult{
			Endpoint:           "/api/v1/assistant/ask",
			Intent:             intent,
			DataOrigin:         "live",
			DataOriginLabel:    "实测数据",
			AnalysisMode:       "local",
			AnalysisLabel:      "本地摘要",
			Answer:             localAns,
			LocalAuthoritative: localAns,
			Currency:           s.cfg.AI.Currency,
			CloudPermitted:     false,
			CloudBlockReason:   "数据库不可用，已禁用付费请求。",
			SuggestedPrompts:   SupportedQuestions(),
		}, nil
	}
	ds, err := s.resolveDataset(ctx, req.SourceName, req.SourceKind)
	if err != nil {
		return nil, err
	}

	if ds == nil {
		if (req.UseCloud || req.PreviewOnly) && (req.SourceName == "" || req.SourceName == "r4s-live" || req.SourceName == "openwrt-live") {
			return s.openQuestion(ctx, req)
		}
		localAns := StructuredAnswer{
			Summary:      "当前数据库尚未导入任何实测流量样本，暂无可分析的 WAN 或网段数据。",
			EvidenceIDs:  []string{},
			Alternatives: []string{"可通过 CLI 运行 netmind import 导入 NetMind-samples.zip 或单份 CSV。"},
			NextCheck:    "导入样本后重新查询，或前往事件页查看 T06 模拟安全事件。",
			Limitations:  "回溯能力从开始导入或采集之时算起。",
		}
		return &AssistantResult{
			Endpoint:           "/api/v1/assistant/ask",
			Intent:             intent,
			DataOrigin:         "live",
			DataOriginLabel:    "实测数据",
			AnalysisMode:       "local",
			AnalysisLabel:      "本地摘要",
			Answer:             localAns,
			LocalAuthoritative: localAns,
			Currency:           s.cfg.AI.Currency,
			CloudPermitted:     false,
			CloudBlockReason:   "尚无实测样本数据。",
			SuggestedPrompts:   SupportedQuestions(),
		}, nil
	}

	// Bounded local read-only tool calls (<= 4 calls per turn, <= 100 rows enforced in report builder).
	toolCalls := 0
	samples, err := s.st.ListSamples(ctx, ds.SourceName, ds.SourceKind, "", ds.IsSynthetic)
	if err != nil {
		return nil, err
	}
	toolCalls++
	healthRows, err := s.st.ListHealth(ctx, ds.SourceName, ds.IsSynthetic)
	if err != nil {
		return nil, err
	}
	toolCalls++
	queueRows, err := s.st.ListQueues(ctx, ds.SourceName, ds.IsSynthetic)
	if err != nil {
		return nil, err
	}
	toolCalls++
	rollups, err := s.st.ListMinuteRollups(ctx, ds.SourceName, ds.SourceKind, "", ds.IsSynthetic)
	if err != nil {
		return nil, err
	}
	toolCalls++

	// Optional time window filter.
	if req.StartUTCS > 0 || req.EndUTCS > 0 {
		samples = filterSamplesWindow(samples, req.StartUTCS, req.EndUTCS)
	}
	rep := metrics.BuildReplayReport(ds.SourceName, ds.SourceKind, ds.IsSynthetic, samples, healthRows, queueRows, rollups, s.cfg.Location)

	// Build local authoritative answer + desensitized facts strictly from structured metrics.
	payload, evDetails, localAns := buildAskEvidence(intent, rep, req.StartUTCS, req.EndUTCS, s.cfg.Location)
	if ds.IsSynthetic {
		payload.Source = "synthetic"
	} else {
		payload.Source = "live"
	}

	return s.executeWithPolicy(ctx, execParams{
		endpoint:        "/api/v1/assistant/ask",
		intent:          intent,
		isSynthetic:     ds.IsSynthetic,
		systemPrompt:    systemPromptAsk,
		payload:         payload,
		evidenceDetails: evDetails,
		localAns:        localAns,
		useCloud:        req.UseCloud,
		previewOnly:     req.PreviewOnly,
		toolCallsUsed:   toolCalls,
	})
}

func isDeviceTag(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (s *Service) deviceLabel(ctx context.Context, tag string) string {
	if tag == "" {
		return ""
	}
	if s.DeviceLabels != nil {
		if name := s.DeviceLabels(ctx)[tag]; name != "" {
			return name
		}
	} else if s.st != nil {
		if name := s.st.DeviceNames(ctx)[tag]; name != "" {
			return name
		}
	}
	if isDeviceTag(tag) {
		return "设备 " + tag[:5]
	}
	return "未识别设备"
}

// ExplainIncident handles POST /api/v1/incidents/{id}/explain.
// Server-side reads incident.IsSynthetic; NEVER trusts client-supplied flags.
func (s *Service) ExplainIncident(ctx context.Context, req ExplainRequest) (*AssistantResult, error) {
	if s.st == nil {
		return nil, errors.New("database unavailable in degraded mode; cannot load persisted incident")
	}
	inc, err := s.st.GetIncident(ctx, req.IncidentID)
	if err != nil {
		return nil, err
	}
	if inc == nil {
		return nil, fmt.Errorf("incident %q not found", req.IncidentID)
	}

	var evDetails []rules.EvidenceItem
	_ = json.Unmarshal([]byte(inc.EvidenceJSON), &evDetails)
	var alts []string
	_ = json.Unmarshal([]byte(inc.AlternativesJSON), &alts)

	evIDs := make([]string, 0, len(evDetails))
	sanitizedFacts := make([]SanitizedFact, 0, len(evDetails))
	isRouteEvent := inc.RuleID == "P02"
	isGatewayEvent := inc.RuleID == "P01" || inc.RuleID == "Q01" || strings.HasPrefix(inc.RuleID, "H")
	pathKind := ""
	if isRouteEvent {
		if strings.Contains(inc.SubjectAlias, "境外") {
			pathKind = "overseas"
		} else {
			pathKind = "domestic"
		}
	}
	for i, ev := range evDetails {
		id := fmt.Sprintf("E%d", i+1)
		evDetails[i].ID = id
		evIDs = append(evIDs, id)
		fields := sanitizeFactFields(ev.Fields)
		switch inc.RuleID {
		case "D01", "D02", "D03", "D04", "D05", "D02+S02", "H01", "H02", "H03", "S01", "S02", "P01", "P02", "Q01", "Q02":
			fields["rule"] = inc.RuleID
		}
		if pathKind != "" {
			fields["path_kind"] = pathKind
			if base, ok := fields["baseline_ms"]; ok {
				if _, hasCur := fields["current_ms"]; !hasCur {
					switch bv := base.(type) {
					case float64:
						fields["slow_threshold_ms"] = bv * 2
					case int64:
						fields["slow_threshold_ms"] = bv * 2
					case int:
						fields["slow_threshold_ms"] = bv * 2
					}
				}
				fields["trigger_condition"] = "5m_median_exceeded_2x_baseline"
			} else if _, ok := fields["failures"]; ok {
				fields["trigger_condition"] = "consecutive_timeouts"
			}
		}
		sanitizedFacts = append(sanitizedFacts, SanitizedFact{ID: id, Fields: fields})
	}

	burst := false
	for _, ev := range evDetails {
		if ev.Fields["new_unknown_targets_15m"] != nil {
			burst = true
		}
	}
	if burst && !inc.IsSynthetic && isDeviceTag(inc.SubjectAlias) {
		rows := s.eventTargets(ctx, *inc, evDetails)
		ports := map[string]int{}
		categories := map[string]int{}
		for _, t := range rows {
			if t.DstPort == 53 {
				ports["dns"]++
			} else if t.DstPort == 443 || t.DstPort == 80 {
				ports["web"]++
			} else {
				ports["other"]++
			}
			if category := threat.ClassifyHost(t.Host); category != "" {
				categories[category]++
			}
		}
		if len(sanitizedFacts) > 0 {
			fields := sanitizedFacts[0].Fields
			distinct := map[string]bool{}
			var ips []string
			for _, row := range rows {
				if row.DstIP != "" && !distinct[row.DstIP] {
					distinct[row.DstIP] = true
					ips = append(ips, row.DstIP)
				}
			}
			fields["distinct_observed_ips"] = len(ips)
			if len(ips) > 0 && s.TargetMatches != nil {
				if hits, ready := s.TargetMatches(ips); ready {
					fields["observed_ips_matching_current_threat_list"] = hits
				}
			}
			fields["address_port_sample_count"] = len(rows)
			fields["ports_by_type"] = ports
			fields["service_categories"] = categories
			fields["addresses_reconstructed"] = inc.RuleVersion != "r4s-4"
			fields["sample_not_whole_group"] = inc.RuleVersion != "r4s-4"
			delete(fields, "dst_port")
			delete(fields, "hit_count")
		}
	}
	if !burst && s.ForensicContext != nil && !inc.IsSynthetic && !isRouteEvent && !isGatewayEvent {
		if fMap := s.ForensicContext(ctx, *inc); len(fMap) > 0 {
			clean := map[string]any{}
			for k, v := range fMap {
				switch tv := v.(type) {
				case string:
					clean[k] = ScrubLogText(tv)
				case int, int64, float64, bool, map[string]int:
					clean[k] = tv
				}
			}
			if len(clean) > 0 {
				fid := fmt.Sprintf("E%d", len(sanitizedFacts)+1)
				evIDs = append(evIDs, fid)
				sanitizedFacts = append(sanitizedFacts, SanitizedFact{ID: fid, Fields: clean})
				evDetails = append(evDetails, rules.EvidenceItem{
					ID:      fid,
					Kind:    "target_forensics",
					Summary: "目标连接行为与本地威胁情报取证摘要（已脱敏）",
					Fields:  clean,
				})
			}
		}
	}

	srcLabel := "live"
	intent := "explain_incident"
	if inc.IsSynthetic {
		srcLabel = "synthetic"
	}
	if strings.Contains(inc.RuleID, "D02") || strings.Contains(inc.RuleID, "S02") {
		intent = "explain_upload"
	} else if inc.RuleID == "D04" || inc.RuleID == "D05" || inc.RuleID == "S01" {
		intent = "explain_connection"
	} else if inc.RuleID == "H01" {
		intent = "explain_gap"
	} else if isRouteEvent {
		intent = "explain_route"
	}

	qTrim := strings.TrimSpace(req.Question)
	qLow := strings.ToLower(qTrim)
	askingMalware := strings.Contains(qTrim, "木马") || strings.Contains(qTrim, "病毒") || strings.Contains(qTrim, "后门") || strings.Contains(qTrim, "中毒") || strings.Contains(qTrim, "恶意") || strings.Contains(qLow, "malware") || strings.Contains(qLow, "trojan") || strings.Contains(qLow, "virus")
	if askingMalware {
		intent = "investigate_malware"
		if len(sanitizedFacts) > 0 {
			sanitizedFacts[len(sanitizedFacts)-1].Fields["malware_confirmed"] = false
			sanitizedFacts[len(sanitizedFacts)-1].Fields["user_focus"] = "malware_assessment"
		}
	}

	winMin := int(math.Round(float64(inc.EndUTCS-inc.StartUTCS) / 60.0))
	if winMin <= 0 {
		winMin = 15
	}

	subject := anonymizeSubject(inc.SubjectAlias)
	prompt := systemPromptExplain
	if isRouteEvent {
		if pathKind == "overseas" {
			subject = "PATH_OVERSEAS"
		} else {
			subject = "PATH_DOMESTIC"
		}
		prompt += " 这是路由器参考出口线路（path_kind=domestic 为国内线路，overseas 为境外线路）的响应变慢或超时事件，不是终端设备问题。严禁提及“设备 A”或要求排查设备备份/同步。请直接点明是国内线路还是境外线路变慢、对比历史基线耗时，并给出排查宽带出口或检查/切换代理节点的具体建议。"
	} else if isGatewayEvent {
		subject = "GATEWAY"
		prompt += " 这是路由器网关自身的运行或队列事件，不是某台终端设备，严禁提及“设备 A”。"
	}
	if !inc.IsSynthetic {
		ctx = withEnglishReply(ctx, wantEnglish(req.Language, qTrim))
		ctx = s.withConversation(ctx, qTrim, req.previous)
		var incTargets []map[string]any
		ctx, incTargets = s.registerIncidentAliases(ctx, *inc, evDetails)
		if len(incTargets) > 0 && len(sanitizedFacts) > 0 {
			sanitizedFacts[0].Fields["incident_targets"] = incTargets
		}
		prompt += " 若输入中包含 [[DEV_1]]、[[NODE_1]]、[[GRP_1]]、[[DST_1]] 等双中括号代号，请在回答中直接原样引用，路由器会自动在本地还原为真实名称。"
		if isDeviceTag(inc.SubjectAlias) && len(sanitizedFacts) > 0 {
			if c, ok := ctx.Value(conversationKey{}).(conversation); ok && c.vault != nil {
				sanitizedFacts[0].Fields["incident_device"] = c.vault.RegisterDevice(inc.SubjectAlias, s.deviceLabel(ctx, inc.SubjectAlias))
			}
			zone := ""
			if s.DeviceLabels != nil {
				_, zone, _ = strings.Cut(s.DeviceLabels(ctx)[inc.SubjectAlias], " · ")
			}
			switch zone {
			case "Proxy":
				sanitizedFacts[0].Fields["access_network"] = "分流无线网，可直连或经代理"
			case "Game", "Direct":
				sanitizedFacts[0].Fields["access_network"] = zone
			}
			if sanitizedFacts[0].Fields["route"] == nil {
				sanitizedFacts[0].Fields["event_route"] = "未知，不能判断当时是否经过代理"
			}
			prompt += " network_zone 仅指接入网络。Proxy 是分流网络，可能有直连；只有 route 才是实际路径，缺失时不得推测经过 VPN 或直连。"
		}
		if burst {
			prompt += " 事件统计的是一组新目标，并非单一连接。旧版数量按地址、端口、协议组合计数，不能当作独立服务器总数。候选仅供参考，名单命中情况未知时不要声称未命中。"
		}
		if isDeviceTag(inc.SubjectAlias) {
			if reply := s.localDestinations(ctx, *inc, evDetails, qTrim); reply != nil {
				if req.previous != nil {
					prev := req.previous.SanitizedPreview
					reply.SanitizedPreview.History = append([]string{}, prev.History...)
					if prev.Query != "" {
						reply.SanitizedPreview.History = append(reply.SanitizedPreview.History, prev.Query)
					}
				}
				return reply, nil
			}
		}
		if len(sanitizedFacts) > 0 && (inc.RuleID == "D04" || inc.RuleID == "D05") {
			sanitizedFacts[0].Fields["reviewed_normal"] = inc.UserLabel == "正常"
			loc := s.cfg.Location
			if loc == nil {
				loc = time.UTC
			}
			sanitizedFacts[0].Fields["event_time"] = time.Unix(inc.StartUTCS, 0).In(loc).Format("01-02 15:04")
			if inc.RuleVersion != "r4s-4" {
				prompt += " 重复采样可能把长连接当成多次连接，跨小时出现也不能证明周期性。没有其他证据时，先说明单靠这些现象不足以判定木马。"
				for _, f := range sanitizedFacts {
					for _, k := range []string{"hit_count", "connection_count", "target_upload_mb", "target_download_mb", "upload_to_download_ratio", "risk_level", "periodic_buckets", "distinct_hours", "first_seen_utc_s"} {
						delete(f.Fields, k)
					}
					f.Fields["legacy_snapshot_counts_unreliable"] = true
				}
			}
		}
	}
	if wantEnglish(req.Language, qTrim) {
		prompt += " IMPORTANT: Respond strictly in natural, concise English for all JSON string values (summary, alternatives, next_check, limitations). Separate Confirmed Facts vs Hypotheses clearly when assessing malware risk."
		if len(sanitizedFacts) > 0 {
			sanitizedFacts[0].Fields["response_lang"] = "en"
		}
	}

	payload := SanitizedPayload{
		Source:    srcLabel,
		Intent:    intent,
		WindowMin: winMin,
		Subject:   subject,
		Facts:     sanitizedFacts,
	}

	localAns := StructuredAnswer{
		Summary:      inc.SummaryLocal,
		EvidenceIDs:  evIDs,
		Alternatives: alts,
		NextCheck:    inc.NextCheckLocal,
		Limitations:  inc.LimitationsLocal,
	}

	if !inc.IsSynthetic && inc.RuleVersion != "r4s-4" && (inc.RuleID == "D04" || inc.RuleID == "D05") {
		localAns.Summary = "观察到多次外部连接。旧记录可能重复计数，无法据此认定异常。"
	}
	if askingMalware && !inc.IsSynthetic {
		localAns.Summary = "目前的连接记录不足以判断是否有木马。"
		if inc.RuleID == "D04" {
			localAns.Summary += "打开网页或应用也会同时连接多个新地址。"
		}
		if inc.RuleID == "D05" {
			localAns.Summary += "后台同步和在线消息也会反复联网。"
		}
	} else if qTrim != "" && !inc.IsSynthetic {
		localAns.Summary = "暂时无法从这条事件的记录中确定答案。"
	}

	result, e := s.executeWithPolicy(ctx, execParams{
		endpoint:           fmt.Sprintf("/api/v1/incidents/%s/explain", inc.ID),
		intent:             intent,
		isSynthetic:        inc.IsSynthetic,
		systemPrompt:       prompt,
		payload:            payload,
		evidenceDetails:    evDetails,
		localAns:           localAns,
		useCloud:           req.UseCloud,
		previewOnly:        req.PreviewOnly,
		toolCallsUsed:      1,
		forbidMalwareClaim: true,
	})
	if result != nil {
		if result.Answer.LocalLookup == "destinations" && qTrim != "" && !inc.IsSynthetic && isDeviceTag(inc.SubjectAlias) {
			list := s.destinationList(ctx, *inc, evDetails, qTrim)
			result.MobileSummary = list.MobileSummary
			result.Intent = list.Intent
			result.Answer.Summary = list.MobileSummary
			result.Answer.LocalLookup = ""
		} else {
			result.MobileSummary = mobileSummary(result)
		}
		if !inc.IsSynthetic {
			switch {
			case isRouteEvent:
				if s.PathLabel != nil {
					result.LocalDevice = s.PathLabel(inc.SubjectAlias)
				} else if pathKind == "overseas" {
					result.LocalDevice = "境外线路（Google 204）"
				} else {
					result.LocalDevice = "国内线路（小米 204）"
				}
			case isGatewayEvent:
				result.LocalDevice = "家中路由器"
			case isDeviceTag(inc.SubjectAlias):
				result.LocalDevice = s.deviceLabel(ctx, inc.SubjectAlias)
			}
		}
	}
	return result, e
}

type execParams struct {
	endpoint           string
	intent             string
	isSynthetic        bool
	systemPrompt       string
	payload            SanitizedPayload
	evidenceDetails    []rules.EvidenceItem
	localAns           StructuredAnswer
	useCloud           bool
	previewOnly        bool
	toolCallsUsed      int
	forbidMalwareClaim bool
}

func (s *Service) executeWithPolicy(ctx context.Context, p execParams) (*AssistantResult, error) {
	s.enrichQuestion(ctx, &p)
	if isEnglishReply(ctx) && !strings.Contains(p.systemPrompt, "Respond strictly in") {
		p.systemPrompt += " IMPORTANT: Respond strictly in clear, natural, concise English for all JSON text values (summary, alternatives, next_check, limitations). Preserve double-bracket placeholders like [[DEV_1]], [[NODE_1]], [[GRP_1]], [[DST_1]] verbatim so the router can restore real local names. Keep the exact JSON schema."
		if len(p.payload.Facts) > 0 && p.payload.Facts[0].Fields != nil {
			p.payload.Facts[0].Fields["response_lang"] = "en"
		}
	}
	payloadBytes, err := json.Marshal(p.payload)
	if err != nil {
		return nil, err
	}

	origin := "live"
	originLabel := "实测数据"
	if p.isSynthetic {
		origin = "synthetic"
		originLabel = "模拟数据"
	}

	estCost := s.estimateReservationCost(p.systemPrompt, string(payloadBytes))
	permitted, blockReason := s.checkCloudEligibility(p.isSynthetic)

	res := &AssistantResult{
		Endpoint:           p.endpoint,
		Intent:             p.intent,
		DataOrigin:         origin,
		DataOriginLabel:    originLabel,
		AnalysisMode:       "local",
		AnalysisLabel:      "本地摘要",
		Model:              s.cfg.AI.Model,
		Provider:           s.cfg.AI.Provider,
		Answer:             p.localAns,
		LocalAuthoritative: p.localAns,
		EvidenceDetails:    p.evidenceDetails,
		SanitizedPreview:   p.payload,
		EstimatedCost:      round6(estCost),
		Currency:           s.cfg.AI.Currency,
		CloudPermitted:     permitted,
		CloudBlockReason:   blockReason,
		ToolCallsUsed:      p.toolCallsUsed,
	}

	// Hard privacy audit even on preview so user sees any violation immediately.
	if err := AuditOutboundJSON(payloadBytes); err != nil {
		res.CloudPermitted = false
		res.CloudBlockReason = err.Error()
		res.ErrorCategory = "privacy_blocked"
		res.FallbackReason = err.Error()
		return res, nil
	}

	if len(p.payload.Facts) == 0 || p.payload.Facts[0].Fields["requested_covered"] == false {
		res.CloudPermitted = false
		res.CloudBlockReason = "暂无记录"
		return res, nil
	}
	if p.previewOnly || !p.useCloud {
		if p.previewOnly {
			res.AnalysisMode = "preview"
		}
		return res, nil
	}

	if !permitted {
		res.AnalysisMode = "local_fallback"
		res.FallbackReason = blockReason
		res.ErrorCategory = classifyBlockCategory(blockReason)
		return res, nil
	}

	// Check 10-minute local cache (strictly separated by synthetic vs live, model, endpoint, payload hash).
	now := s.nowFn().UTC()
	cacheKey := buildCacheKey(p.endpoint, s.cfg.AI.Model, p.isSynthetic, payloadBytes)
	if s.cfg.AI.CacheTTLMinutes > 0 {
		if cachedJSON, ok := s.st.GetAICache(ctx, cacheKey, now.Unix()); ok {
			var cachedAns StructuredAnswer
			if json.Unmarshal([]byte(cachedJSON), &cachedAns) == nil {
				res.Answer = s.restoreAnswer(ctx, cachedAns)
				res.AnalysisMode = "cloud"
				res.AnalysisLabel = "云端分析"
				res.Cached = true
				return res, nil
			}
		}
	}

	// Atomically reserve daily quota & monthly budget BEFORE issuing HTTP call (A05).
	nowHK := now.In(s.cfg.Location)
	reqID := makeRequestID(now, p.endpoint, payloadBytes)
	evIDs := validEvidenceIDSlice(p.payload.Facts)
	evIDsJSON, _ := json.Marshal(evIDs)

	err = s.st.ReserveAIUsage(ctx, store.AIUsageRow{
		RequestID:       reqID,
		CreatedAtUTC:    now.Unix(),
		HKDate:          nowHK.Format("2006-01-02"),
		HKMonth:         nowHK.Format("2006-01"),
		Endpoint:        p.endpoint,
		Provider:        s.provider.Name(),
		Model:           s.cfg.AI.Model,
		IsSynthetic:     p.isSynthetic,
		ReservedCost:    estCost,
		Currency:        s.cfg.AI.Currency,
		EvidenceIDsJSON: string(evIDsJSON),
	}, s.cfg.AI.DailyRequests, s.cfg.AI.MonthlyBudget, s.cfg.AI.Unlimited)
	if err != nil {
		res.AnalysisMode = "local_fallback"
		if errors.Is(err, store.ErrDailyQuotaLimit) {
			res.ErrorCategory = "quota_exceeded"
			res.FallbackReason = fmt.Sprintf("已达到当日云端调用上限（%d 次），已回退本地摘要", s.cfg.AI.DailyRequests)
		} else if errors.Is(err, store.ErrMonthlyBudgetCap) {
			res.ErrorCategory = "budget_exceeded"
			res.FallbackReason = fmt.Sprintf("已达到当月预算上限（%.2f %s），已回退本地摘要", s.cfg.AI.MonthlyBudget, s.cfg.AI.Currency)
		} else {
			res.ErrorCategory = "ledger_error"
			res.FallbackReason = fmt.Sprintf("账本预留失败（%v），已回退本地摘要", err)
		}
		return res, nil
	}

	res.RequestID = reqID

	// Issue AT MOST ONE external model request (zero automatic retries).
	provResp, callErr := s.provider.Complete(ctx, ProviderRequest{
		Model:           s.cfg.AI.Model,
		SystemPrompt:    p.systemPrompt,
		UserPayloadJSON: string(payloadBytes),
		MaxOutputTokens: s.cfg.AI.MaxOutputTokens,
		ThinkingMode:    s.cfg.AI.ThinkingMode,
	})
	if callErr != nil {
		cat := "provider_error"
		uncertain := true
		msg := ScrubLogText(callErr.Error())
		var pe *ProviderError
		if errors.As(callErr, &pe) {
			cat = pe.Category
			uncertain = pe.Uncertain
			msg = pe.Message
		}
		if uncertain {
			// Retain reserved_cost for reconciliation on timeout / truncated / unknown billing state.
			_ = s.st.SettleAIUsage(ctx, reqID, "unreconciled", nil, 0, 0, 0, 0, 0, cat, "")
		} else {
			zero := 0.0
			_ = s.st.SettleAIUsage(ctx, reqID, "failed", &zero, 0, 0, 0, 0, 0, cat, "")
		}
		res.AnalysisMode = "local_fallback"
		res.ErrorCategory = cat
		res.FallbackReason = fmt.Sprintf("云端调用失败（%s）：%s，已自动回退本地摘要", cat, msg)
		return res, nil
	}

	// Calculate settled cost from reported usage (or retain reserved cost if usage missing).
	var settledPtr *float64
	usageStatus := "unreconciled"
	if provResp.Usage.HasUsage {
		cost := s.computeActualCost(provResp.Usage)
		settledPtr = &cost
		usageStatus = "settled"
	}

	// Validate structured JSON output & evidence IDs strictly (A04).
	parsedAns, valErr := parseAndVerifyAnswer(provResp.Content, p.payload.Facts, p.forbidMalwareClaim)
	if valErr != nil {
		errCat := "invalid_json"
		if strings.Contains(valErr.Error(), "evidence_id") {
			errCat = "fabricated_evidence"
		} else if strings.Contains(valErr.Error(), "malware") {
			errCat = "unsafe_assertion"
		}
		_ = s.st.SettleAIUsage(ctx, reqID, usageStatus, settledPtr,
			provResp.Usage.PromptTokens, provResp.Usage.CachedTokens,
			provResp.Usage.CompletionTokens, provResp.Usage.ReasoningTokens,
			provResp.Usage.TotalTokens, errCat, "")
		res.AnalysisMode = "local_fallback"
		res.ErrorCategory = errCat
		res.FallbackReason = fmt.Sprintf("云端响应未通过本地核验（%s）：%v，已丢弃并回退本地摘要", errCat, valErr)
		if provResp.Usage.HasUsage {
			u := provResp.Usage
			res.Usage = &u
			res.SettledCost = settledPtr
		}
		return res, nil
	}

	// Success! Settle ledger & write local cache.
	verifiedEvJSON, _ := json.Marshal(parsedAns.EvidenceIDs)
	_ = s.st.SettleAIUsage(ctx, reqID, usageStatus, settledPtr,
		provResp.Usage.PromptTokens, provResp.Usage.CachedTokens,
		provResp.Usage.CompletionTokens, provResp.Usage.ReasoningTokens,
		provResp.Usage.TotalTokens, "", string(verifiedEvJSON))

	if s.cfg.AI.CacheTTLMinutes > 0 {
		if b, err := json.Marshal(parsedAns); err == nil {
			_ = s.st.PutAICache(ctx, cacheKey, p.endpoint, provResp.Model, p.isSynthetic, string(b), now.Unix(), int64(s.cfg.AI.CacheTTLMinutes*60))
		}
	}

	res.Model = provResp.Model
	res.Answer = s.restoreAnswer(ctx, parsedAns)
	res.AnalysisMode = "cloud"
	res.AnalysisLabel = "云端分析"
	if provResp.Usage.HasUsage {
		u := provResp.Usage
		res.Usage = &u
		res.SettledCost = settledPtr
	}
	return res, nil
}

func (s *Service) checkCloudEligibility(isSynthetic bool) (bool, string) {
	if s.cfg.AI.Mode == "off" || s.cfg.AI.Provider == "offline" {
		return false, "云端 AI 已关闭（NETMIND_AI_MODE=off），当前仅提供本地摘要。"
	}
	if s.st == nil {
		return false, "数据库当前不可用（挂载缺失或写保护），为防账本失真已禁用付费云端请求。"
	}
	if s.dbHealthyFn != nil {
		if ok, reason := s.dbHealthyFn(); !ok {
			return false, "数据库处于只读或停写保护状态（" + reason + "），已禁用付费云端请求。"
		}
	}
	if s.clockSyncedFn != nil && !s.clockSyncedFn() {
		return false, "路由器系统时钟尚未完成 NTP 对时，暂不重置预算或发起付费云端调用。"
	}
	if !s.cfg.AI.PricingValid() {
		return false, "未配置完整的模型单价、币种与生效日期，禁止发起付费调用。"
	}
	if !isSynthetic && !s.cfg.AI.AllowLiveSummaries {
		return false, "当前 NETMIND_AI_ALLOW_LIVE_SUMMARIES=false，默认禁止外发实测摘要；请先核对脱敏预览，再在后端配置中开启。"
	}
	if _, err := s.cfg.AI.ReadAPIKey(); err != nil && s.provider.Name() == "deepseek_chat" {
		return false, "后端未检测到可读的 API 密钥文件，已保留本地摘要。"
	}
	return true, ""
}

func classifyBlockCategory(reason string) string {
	switch {
	case strings.Contains(reason, "ALLOW_LIVE_SUMMARIES"):
		return "live_disabled"
	case strings.Contains(reason, "NETMIND_AI_MODE=off"):
		return "ai_off"
	case strings.Contains(reason, "密钥"):
		return "auth_missing"
	case strings.Contains(reason, "单价"):
		return "pricing_missing"
	default:
		return "policy_blocked"
	}
}

// Estimated reservation. Unlimited mode omits the output limit and settles from actual usage.
// Use generous input token estimate (bytes/2 + 256 overhead) at peak uncached input price
// plus MaxOutputTokens at output price.
func (s *Service) estimateReservationCost(sysPrompt, userJSON string) float64 {
	estIn := float64(len(sysPrompt)+len(userJSON))/2.0 + 256.0
	if estIn < 1000 {
		estIn = 1000
	}
	estOut := float64(s.cfg.AI.MaxOutputTokens)
	return (estIn/1_000_000.0)*s.cfg.AI.PriceInputUncached + (estOut/1_000_000.0)*s.cfg.AI.PriceOutput
}

// computeActualCost settles usage from provider response without double-counting reasoning tokens
// (DeepSeek completion_tokens already includes reasoning_tokens).
func (s *Service) computeActualCost(u ProviderUsage) float64 {
	cached := u.CachedTokens
	if cached > u.PromptTokens {
		cached = u.PromptTokens
	}
	uncached := u.PromptTokens - cached
	cost := (float64(uncached)/1_000_000.0)*s.cfg.AI.PriceInputUncached +
		(float64(cached)/1_000_000.0)*s.cfg.AI.PriceInputCached +
		(float64(u.CompletionTokens)/1_000_000.0)*s.cfg.AI.PriceOutput
	return round6(cost)
}

func parseAndVerifyAnswer(raw string, facts []SanitizedFact, forbidMalwareClaim bool) (StructuredAnswer, error) {
	cleaned := strings.TrimSpace(raw)
	// Strip accidental fenced code block if model wrapped JSON.
	if strings.HasPrefix(cleaned, "```") {
		cleaned = strings.TrimPrefix(cleaned, "```json")
		cleaned = strings.TrimPrefix(cleaned, "```")
		cleaned = strings.TrimSuffix(cleaned, "```")
		cleaned = strings.TrimSpace(cleaned)
	}
	var ans StructuredAnswer
	if err := json.Unmarshal([]byte(cleaned), &ans); err != nil {
		return StructuredAnswer{}, fmt.Errorf("JSON 解析失败: %w", err)
	}
	ans.Summary = strings.TrimSpace(ans.Summary)
	ans.NextCheck = strings.TrimSpace(ans.NextCheck)
	ans.Limitations = strings.TrimSpace(ans.Limitations)
	if ans.Summary == "" || ans.NextCheck == "" || ans.Limitations == "" {
		return StructuredAnswer{}, errors.New("缺少必填字段 summary/next_check/limitations")
	}
	if len(ans.Summary) > 1500 || len(ans.NextCheck) > 800 || len(ans.Limitations) > 1000 {
		return StructuredAnswer{}, errors.New("返回字段超出允许长度")
	}
	validSet := map[string]bool{}
	for _, f := range facts {
		validSet[f.ID] = true
	}
	if len(validSet) > 0 && len(ans.EvidenceIDs) == 0 {
		return StructuredAnswer{}, errors.New("evidence_id 列表为空")
	}
	for _, id := range ans.EvidenceIDs {
		if !validSet[id] {
			return StructuredAnswer{}, fmt.Errorf("检测到未在本地事实中存在的 evidence_id: %q", id)
		}
	}
	if forbidMalwareClaim {
		lower := strings.ToLower(ans.Summary)
		// Reject affirmative malware claims while allowing negations like "不能断言已感染"/"未确认感染".
		badPhrases := []string{"已确认感染", "确认为木马", "确定感染恶意软件", "必定被感染", "confirmed malware"}
		for _, bp := range badPhrases {
			if strings.Contains(lower, bp) {
				return StructuredAnswer{}, fmt.Errorf("unsafe malware assertion detected: %q", bp)
			}
		}
	}
	return ans, nil
}

func (s *Service) resolveDataset(ctx context.Context, sourceName, sourceKind string) (*store.DatasetInfo, error) {
	list, err := s.st.ListDatasets(ctx)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, nil
	}
	// Exact match if caller specified sourceName/sourceKind.
	for i := range list {
		if sourceName != "" && list[i].SourceName != sourceName {
			continue
		}
		if sourceKind != "" && list[i].SourceKind != sourceKind {
			continue
		}
		if !list[i].IsSynthetic {
			return &list[i], nil
		}
	}
	// Prefer live v2_cumulative as primary source (never mix v1 & v2).
	for i := range list {
		if !list[i].IsSynthetic && list[i].SourceKind == "v2_cumulative" {
			return &list[i], nil
		}
	}
	for i := range list {
		if !list[i].IsSynthetic {
			return &list[i], nil
		}
	}
	return &list[0], nil
}

func filterSamplesWindow(samples []store.SampleRow, startUTCS, endUTCS int64) []store.SampleRow {
	var out []store.SampleRow
	for _, s := range samples {
		if startUTCS > 0 && s.UnixS < startUTCS {
			continue
		}
		if endUTCS > 0 && s.UnixS > endUTCS {
			continue
		}
		out = append(out, s)
	}
	return out
}

func buildAskEvidence(intent string, rep metrics.ReplayReport, reqStart, reqEnd int64, loc *time.Location) (SanitizedPayload, []rules.EvidenceItem, StructuredAnswer) {
	timeSpan := fmt.Sprintf("%s–%s", rep.StartHK, rep.EndHK)
	var wan *metrics.InterfaceSummary
	for i := range rep.Interfaces {
		if rep.Interfaces[i].Meta.Ifname == "eth0" {
			wan = &rep.Interfaces[i]
			break
		}
	}

	var facts []SanitizedFact
	var evDetails []rules.EvidenceItem
	addFact := func(id, kind, summary string, fields map[string]any) {
		facts = append(facts, SanitizedFact{ID: id, Fields: fields})
		evDetails = append(evDetails, rules.EvidenceItem{ID: id, Kind: kind, Summary: summary, Fields: fields})
	}

	// If requested window falls outside collected data, explicitly state missing evidence!
	if (reqStart > 0 && reqEnd > 0) && (reqEnd < rep.StartUTCS || reqStart > rep.EndUTCS) {
		addFact("E1", "coverage_miss", fmt.Sprintf("当前样本时间范围为 %s，缺少所询问时段的数据。", timeSpan), map[string]any{
			"available_span":    timeSpan,
			"requested_covered": false,
		})
		ans := StructuredAnswer{
			Summary:      fmt.Sprintf("当前本地库仅覆盖 %s 的采样数据，缺少所询问时段的证据，无法做出判断。", timeSpan),
			EvidenceIDs:  []string{"E1"},
			Alternatives: []string{"历史回溯能力仅从开始采集或导入之时算起。"},
			NextCheck:    "调整时间范围到已有数据区间，或导入对应时段的采集样本。",
			Limitations:  "缺少目标时间窗的采样数据。",
		}
		return SanitizedPayload{Intent: intent, TimeSpan: timeSpan, Subject: "WAN", Facts: facts}, evDetails, ans
	}

	switch intent {
	case "usage":
		if wan != nil {
			addFact("E1", "usage", timeSpan, map[string]any{"up_mib": round2(float64(wan.UpBytes) / 1048576), "down_mib": round2(float64(wan.DownBytes) / 1048576)})
		}
		a := StructuredAnswer{Summary: "暂无可用记录。", EvidenceIDs: validEvidenceIDSlice(facts)}
		if wan != nil {
			a.Summary = fmt.Sprintf("这段时间下载了%s，上传了%s。", friendlyBytes(float64(wan.DownBytes)), friendlyBytes(float64(wan.UpBytes)))
		}
		return SanitizedPayload{Intent: intent, TimeSpan: timeSpan, Subject: "WAN", Facts: facts}, evDetails, a
	case "who_uploaded":
		if wan != nil {
			addFact("E1", "wan_boundary", fmt.Sprintf("WAN (eth0) 在 %s 累计上行 %s，均速 %.2f kbit/s，区间峰值 %.2f kbit/s（发生在 %s）。", timeSpan, metrics.FormatBytes(wan.UpBytes), wan.UpAvgKbps, wan.UpPeakKbps, wan.UpPeakTimeHK), map[string]any{
				"window_span":      timeSpan,
				"wan_up_bytes":     wan.UpBytes,
				"wan_up_avg_kbps":  round2(wan.UpAvgKbps),
				"wan_up_peak_kbps": round2(wan.UpPeakKbps),
				"wan_up_peak_time": wan.UpPeakTimeHK,
			})
		}
		if rep.PeakSixUpWAN != nil {
			addFact("E2", "six_bucket_peak", fmt.Sprintf("每 6 段固定对照中，WAN 上行最高组为 %s–%s，均速 %.2f kbit/s。", rep.PeakSixUpWAN.StartHK, rep.PeakSixUpWAN.EndHK, rep.PeakSixUpWAN.UpKbps), map[string]any{
				"peak_six_start":   rep.PeakSixUpWAN.StartHK,
				"peak_six_end":     rep.PeakSixUpWAN.EndHK,
				"peak_six_up_kbps": round2(rep.PeakSixUpWAN.UpKbps),
			})
		}
		addFact("E3", "attribution_boundary", "本时间段没有可匹配的独立设备计量，不能按接口总量指认设备。", map[string]any{
			"per_device_metering_enabled": false,
			"can_attribute_device":        false,
		})
		ans := StructuredAnswer{
			Summary:      "当前无法根据 WAN 或网段接口总量指认具体上传设备（E3）。在已有样本中，WAN 区间上行峰值与 6 段最高组可定位到具体时间段（E1、E2），但仅代表经过 R4S 的网关级流量。",
			EvidenceIDs:  validEvidenceIDSlice(facts),
			Alternatives: []string{"若样本仅看到 Proxy 网段活跃，可能包含管理 SSH、本地代理通信及多台终端的合并流量。", "电脑有线直连光猫的流量绕过 R4S，不会出现在接口统计中。"},
			NextCheck:    "查看设备页的独立上下行增量、地址匹配和覆盖情况。",
			Limitations:  "首版只有接口级数据，严禁凭 WAN 总量猜测某台手机或应用。",
		}
		return SanitizedPayload{Intent: intent, TimeSpan: timeSpan, Subject: "WAN", Facts: facts}, evDetails, ans

	case "coverage_gaps":
		if wan != nil {
			addFact("E1", "coverage", fmt.Sprintf("WAN (eth0) 共 %d 个读数，%d 个有效差分区间，总有效时长 %.2f 秒，覆盖率 %.2f%%，无效/切段数 %d。", wan.ReadingCount, wan.ValidIntervals, wan.TotalValidSec, wan.CoveragePct, wan.InvalidCount), map[string]any{
				"readings":        wan.ReadingCount,
				"valid_intervals": wan.ValidIntervals,
				"total_valid_s":   wan.TotalValidSec,
				"coverage_pct":    wan.CoveragePct,
				"invalid_count":   wan.InvalidCount,
				"gap_events":      len(rep.Gaps),
			})
		}
		ineligible := 0
		totalMins := len(rep.MinuteBuckets["eth0"])
		for _, m := range rep.MinuteBuckets["eth0"] {
			if !m.EligibleForPeak {
				ineligible++
			}
		}
		addFact("E2", "minute_coverage", fmt.Sprintf("自然分钟桶共 %d 个，其中 %d 个因覆盖率不足 90%% 不参与最高值排名（边界起始/结束分钟通常覆盖不足）。", totalMins, ineligible), map[string]any{
			"total_minutes":            totalMins,
			"ineligible_lt_90_minutes": ineligible,
		})
		summary := fmt.Sprintf("在 %s 期间，WAN 共采集 %d 个有效区间（%.2f 秒），覆盖率 %.2f%%，检测到 %d 次 H01 断采缺口（E1）。自然分钟维度有 %d/%d 个分钟覆盖率不足 90%%，已自动排除出峰值排名（E2）。",
			timeSpan, safeValidIntervals(wan), safeValidSec(wan), safeCoverage(wan), len(rep.Gaps), ineligible, totalMins)
		ans := StructuredAnswer{
			Summary:      summary,
			EvidenceIDs:  validEvidenceIDSlice(facts),
			Alternatives: []string{"采样起止时刻未对齐整分会导致首尾自然分钟覆盖率低于 90%，属正常边界现象而非断采。"},
			NextCheck:    "在总览页切换查看“每 6 段固定对照”与“自然分钟桶”，核对是否出现标灰的 NULL 缺口。",
			Limitations:  "单进程采集端停止或电脑休眠期间无法实时告警，仅在恢复或回放时标记 H01 缺口。",
		}
		return SanitizedPayload{Intent: intent, TimeSpan: timeSpan, Subject: "WAN", Facts: facts}, evDetails, ans

	case "memory_status", "temp_status", "cpu_status", "conntrack_status", "queue_health", "diagnose_lag", "router_overview":
		if rep.Health.SampleCount > 0 {
			hf := map[string]any{"health_samples": rep.Health.SampleCount}
			if rep.Health.CurrentCPUPct != nil {
				hf["cpu_current_pct"] = *rep.Health.CurrentCPUPct
			}
			if rep.Health.CPUMeanPct != nil {
				hf["cpu_mean_pct"] = *rep.Health.CPUMeanPct
			}
			if rep.Health.CPUP95Pct != nil {
				hf["cpu_p95_pct"] = *rep.Health.CPUP95Pct
			}
			if rep.Health.CurrentTempC != nil {
				hf["temp_current_c"] = *rep.Health.CurrentTempC
			}
			if rep.Health.MaxTempC != nil {
				hf["max_temp_c"] = *rep.Health.MaxTempC
			}
			if rep.Health.CurrentMemAvailGiB != nil {
				hf["mem_avail_gb"] = *rep.Health.CurrentMemAvailGiB
			}
			if rep.Health.MemTotalGiB != nil {
				hf["mem_total_gb"] = *rep.Health.MemTotalGiB
			}
			if rep.Health.CurrentMemUsedGiB != nil {
				hf["mem_used_gb"] = *rep.Health.CurrentMemUsedGiB
			}
			if rep.Health.CurrentMemUsedPct != nil {
				hf["mem_used_pct"] = *rep.Health.CurrentMemUsedPct
			}
			if rep.Health.MinMemAvailGiB != nil {
				hf["min_mem_avail_gib"] = *rep.Health.MinMemAvailGiB
			}
			addFact("E1", "router_health", buildLocalHealthSentence(rep.Health), hf)
		}
		for _, qi := range rep.Queues.Interfaces {
			fid := fmt.Sprintf("E%d", len(facts)+1)
			addFact(fid, "cake_queue", fmt.Sprintf("%s (%s–%s，%d 点)：drops 新增 %d，overlimits 新增 %d，最大采样积压 %d 包，句柄变化=%v。", qi.Ifname, qi.FromHK, qi.ToHK, qi.SampleCount, qi.DropsDelta, qi.OverlimitsDelta, qi.MaxBacklogPkts, qi.HandleChanged), map[string]any{
				"ifname":           qi.Ifname,
				"from_hk":          qi.FromHK,
				"to_hk":            qi.ToHK,
				"samples":          qi.SampleCount,
				"drops_delta":      qi.DropsDelta,
				"overlimits_delta": qi.OverlimitsDelta,
				"max_backlog_pkts": qi.MaxBacklogPkts,
				"handle_changed":   qi.HandleChanged,
			})
		}
		if rep.Queues.CTMin != nil && rep.Queues.CTMax != nil {
			fid := fmt.Sprintf("E%d", len(facts)+1)
			addFact(fid, "conntrack", fmt.Sprintf("连接跟踪表数量范围 %d–%d，上限 %d。", *rep.Queues.CTMin, *rep.Queues.CTMax, rep.Queues.CTLimit), map[string]any{
				"ct_min":   *rep.Queues.CTMin,
				"ct_max":   *rep.Queues.CTMax,
				"ct_limit": rep.Queues.CTLimit,
			})
		}
		ans := StructuredAnswer{
			Summary:      buildLocalQueueSummary(rep),
			EvidenceIDs:  validEvidenceIDSlice(facts),
			Alternatives: []string{"overlimits 是 CAKE 整形器触及整形速率/调度的统计，不能直接等同于丢包数。", "队列每 30 秒采样一次，可能漏掉两个采样点之间的毫秒级瞬时积压。"},
			NextCheck:    "如需评估高负载排队与游戏延迟影响，请在受控压测下结合带载延迟采样对照。",
			Limitations:  "仅反映当前窗口内的路由器负载与队列统计。",
		}
		return SanitizedPayload{Intent: intent, TimeSpan: timeSpan, Subject: "GATEWAY", Facts: facts}, evDetails, ans

	case "window_compare":
		for i, is := range rep.Interfaces {
			if i >= 8 {
				break
			}
			fid := fmt.Sprintf("E%d", i+1)
			addFact(fid, "interface_summary", fmt.Sprintf("%s (%s)：下行 %s（均速 %.2f kbit/s），上行 %s（均速 %.2f kbit/s，峰值 %.2f kbit/s）。", is.Meta.Code, is.Meta.Ifname, metrics.FormatBytes(is.DownBytes), is.DownAvgKbps, metrics.FormatBytes(is.UpBytes), is.UpAvgKbps, is.UpPeakKbps), map[string]any{
				"code":          is.Meta.Code,
				"down_bytes":    is.DownBytes,
				"up_bytes":      is.UpBytes,
				"down_avg_kbps": round2(is.DownAvgKbps),
				"up_avg_kbps":   round2(is.UpAvgKbps),
				"up_peak_kbps":  round2(is.UpPeakKbps),
			})
		}
		ans := StructuredAnswer{
			Summary:      buildLocalCompareSummary(rep),
			EvidenceIDs:  validEvidenceIDSlice(facts),
			Alternatives: []string{"Proxy (eth1.50) 上行略高于 WAN 上行通常源于本地管理 SSH、网关自身服务或代理控制开销。", "Direct 与 Game 为 0 增量仅说明该窗口无计数变化，不能替代受控传输验证。"},
			NextCheck:    "在总览页逐个切换 WAN / Proxy / Direct / Game / LAN 曲线查看各时段细节（注意各接口纵轴独立且不可相加）。",
			Limitations:  "WAN 与业务 VLAN 为不同观测层，绝不可相加；电脑有线直连上游的流量未经过 R4S。",
		}
		return SanitizedPayload{Intent: intent, TimeSpan: timeSpan, Subject: "GATEWAY", Facts: facts}, evDetails, ans

	case "peak_download":
		if wan != nil {
			addFact("E1", "wan_down_total", fmt.Sprintf("WAN 在 %s 累计下行 %s，均速 %.2f kbit/s，10 秒单区间最高下行 %.2f kbit/s（终点 %s）。", timeSpan, metrics.FormatBytes(wan.DownBytes), wan.DownAvgKbps, wan.DownPeakKbps, wan.DownPeakTimeHK), map[string]any{
				"window_span":        timeSpan,
				"wan_down_bytes":     wan.DownBytes,
				"wan_down_avg_kbps":  round2(wan.DownAvgKbps),
				"wan_down_peak_kbps": round2(wan.DownPeakKbps),
				"wan_down_peak_time": wan.DownPeakTimeHK,
			})
		}
		var bestSixDown *metrics.SixIntervalBucket
		for i := range rep.SixBucketsWAN {
			if rep.SixBucketsWAN[i].IsPeakDown {
				b := rep.SixBucketsWAN[i]
				bestSixDown = &b
				break
			}
		}
		if bestSixDown != nil {
			addFact("E2", "six_bucket_down_peak", fmt.Sprintf("每 6 段固定对照中，WAN 下行最高组为 %s–%s，均速 %.2f kbit/s（时长 %.2f 秒）。", bestSixDown.StartHK, bestSixDown.EndHK, bestSixDown.DownKbps, bestSixDown.DurationS), map[string]any{
				"peak_six_start":     bestSixDown.StartHK,
				"peak_six_end":       bestSixDown.EndHK,
				"peak_six_down_kbps": round2(bestSixDown.DownKbps),
				"duration_s":         bestSixDown.DurationS,
			})
		}
		ans := StructuredAnswer{
			Summary:      buildLocalPeakDownSummary(wan, bestSixDown, rep),
			EvidenceIDs:  validEvidenceIDSlice(facts),
			Alternatives: []string{"10 秒区间峰值会被平滑，短时突发速率可能更高。"},
			NextCheck:    "结合 Proxy 接口曲线核对同时段下行是否主要来自 52 段。",
			Limitations:  "仅反映穿过 R4S 的 WAN 总下行，无法直接归属到单个终端或应用。",
		}
		return SanitizedPayload{Intent: intent, TimeSpan: timeSpan, Subject: "WAN", Facts: facts}, evDetails, ans

	default: // peak_upload
		if wan != nil {
			addFact("E1", "wan_up_total", fmt.Sprintf("WAN (eth0) 在 %s（%.2f 秒，%d 个有效区间，覆盖率 %.2f%%）累计上行 %s，均速 %.2f kbit/s，单 10 秒区间峰值 %.2f kbit/s（终点 %s）。",
				timeSpan, wan.TotalValidSec, wan.ValidIntervals, wan.CoveragePct, metrics.FormatBytes(wan.UpBytes), wan.UpAvgKbps, wan.UpPeakKbps, wan.UpPeakTimeHK), map[string]any{
				"window_span":      timeSpan,
				"total_valid_s":    wan.TotalValidSec,
				"valid_intervals":  wan.ValidIntervals,
				"coverage_pct":     wan.CoveragePct,
				"wan_up_bytes":     wan.UpBytes,
				"wan_up_avg_kbps":  round2(wan.UpAvgKbps),
				"wan_up_peak_kbps": round2(wan.UpPeakKbps),
				"wan_up_peak_time": wan.UpPeakTimeHK,
				"gap_count":        len(rep.Gaps),
			})
		}
		if rep.PeakSixUpWAN != nil {
			addFact("E2", "six_bucket_peak", fmt.Sprintf("从首个读数起每 6 个 10 秒有效区间合并一组（约 60 秒）：WAN 平均上行最高的一组为 %s–%s，均速 %.2f kbit/s（时长 %.2f 秒）。",
				rep.PeakSixUpWAN.StartHK, rep.PeakSixUpWAN.EndHK, rep.PeakSixUpWAN.UpKbps, rep.PeakSixUpWAN.DurationS), map[string]any{
				"intervals_in_group":       6,
				"group_duration_s":         rep.PeakSixUpWAN.DurationS,
				"peak_6_intervals_start":   rep.PeakSixUpWAN.StartHK,
				"peak_6_intervals_end":     rep.PeakSixUpWAN.EndHK,
				"peak_6_intervals_up_kbps": round2(rep.PeakSixUpWAN.UpKbps),
			})
		}
		if rep.PeakMinuteUpWAN != nil && rep.PeakMinuteUpWAN.UpKbps != nil {
			addFact("E3", "calendar_minute_peak", fmt.Sprintf("按自然分钟统计（仅纳入覆盖率 ≥90%% 的完整分钟）：上行最高自然分钟为 %s，均速 %.2f kbit/s（覆盖率 %.1f%%，跨分估算=%v）。",
				rep.PeakMinuteUpWAN.MinuteHK, *rep.PeakMinuteUpWAN.UpKbps, rep.PeakMinuteUpWAN.CoveragePct, rep.PeakMinuteUpWAN.IsEstimated), map[string]any{
				"peak_minute_hk":   rep.PeakMinuteUpWAN.MinuteHK,
				"peak_minute_kbps": round2(*rep.PeakMinuteUpWAN.UpKbps),
				"coverage_pct":     rep.PeakMinuteUpWAN.CoveragePct,
				"is_estimated":     rep.PeakMinuteUpWAN.IsEstimated,
			})
		}
		addFact("E4", "boundary", "仅基于 WAN/网段接口计数，不能凭此点名具体终端或应用；H01 缺口数为 "+fmt.Sprintf("%d", len(rep.Gaps))+"。", map[string]any{
			"can_attribute_device": false,
			"h01_gap_count":        len(rep.Gaps),
		})
		ans := StructuredAnswer{
			Summary:      buildLocalPeakUpSummary(wan, rep),
			EvidenceIDs:  validEvidenceIDSlice(facts),
			Alternatives: []string{"每 6 段固定对照起点与自然整点分钟存在偏移，两者峰值窗口会略有差异，已分开列示。", "此期间包含常规上网与核查管理通信，且 10 秒均值会平滑瞬时突发。"},
			NextCheck:    "在总览页对照“每 6 段固定对照”与“自然分钟表”，并结合队列页确认该时段 CAKE drops 与 backlog 是否同步上升。",
			Limitations:  "仅覆盖穿过 R4S 的流量，无法据此点名具体设备；电脑直连光猫的流量不计入 WAN。",
		}
		return SanitizedPayload{Intent: intent, TimeSpan: timeSpan, Subject: "WAN", Facts: facts}, evDetails, ans
	}
}

func buildLocalPeakUpSummary(wan *metrics.InterfaceSummary, rep metrics.ReplayReport) string {
	var parts []string
	if rep.PeakSixUpWAN != nil {
		parts = append(parts, fmt.Sprintf("按每 6 段固定对照（约 60 秒），WAN 平均上行最高时段为 %s–%s，均速 %.2f kbit/s（E2）", rep.PeakSixUpWAN.StartHK, rep.PeakSixUpWAN.EndHK, rep.PeakSixUpWAN.UpKbps))
	}
	if rep.PeakMinuteUpWAN != nil && rep.PeakMinuteUpWAN.UpKbps != nil {
		parts = append(parts, fmt.Sprintf("按覆盖率 ≥90%% 的自然分钟统计，最高分钟为 %s，均速 %.2f kbit/s（E3）", rep.PeakMinuteUpWAN.MinuteHK, *rep.PeakMinuteUpWAN.UpKbps))
	}
	if wan != nil {
		parts = append(parts, fmt.Sprintf("单 10 秒区间最高上行为 %.2f kbit/s（终点 %s），全段累计上行 %s、缺口 %d 次（E1）", wan.UpPeakKbps, wan.UpPeakTimeHK, metrics.FormatBytes(wan.UpBytes), len(rep.Gaps)))
	}
	parts = append(parts, "当前仅凭 WAN 计数无法归属到具体设备（E4）。")
	return strings.Join(parts, "；")
}

func buildLocalPeakDownSummary(wan *metrics.InterfaceSummary, bestSix *metrics.SixIntervalBucket, rep metrics.ReplayReport) string {
	if wan == nil {
		return "缺少 WAN 下行数据。"
	}
	s := fmt.Sprintf("WAN 累计下行 %s（均速 %.2f kbit/s），单区间最高下行 %.2f kbit/s（终点 %s，E1）", metrics.FormatBytes(wan.DownBytes), wan.DownAvgKbps, wan.DownPeakKbps, wan.DownPeakTimeHK)
	if bestSix != nil {
		s += fmt.Sprintf("；每 6 段固定对照下行最高组为 %s–%s，均速 %.2f kbit/s（E2）", bestSix.StartHK, bestSix.EndHK, bestSix.DownKbps)
	}
	return s + "。"
}

func buildLocalHealthSentence(h metrics.HealthSummary) string {
	var parts []string
	if h.CurrentCPUPct != nil {
		parts = append(parts, fmt.Sprintf("CPU 当前 %.1f%%", *h.CurrentCPUPct))
	} else if h.CPUMeanPct != nil {
		parts = append(parts, fmt.Sprintf("CPU 均值 %.1f%%", *h.CPUMeanPct))
	}
	if h.CurrentTempC != nil {
		parts = append(parts, fmt.Sprintf("温度 %.1f °C", *h.CurrentTempC))
	} else if h.MaxTempC != nil {
		parts = append(parts, fmt.Sprintf("最高温度 %.1f °C", *h.MaxTempC))
	}
	if h.CurrentMemUsedGiB != nil && h.MemTotalGiB != nil && h.CurrentMemUsedPct != nil {
		parts = append(parts, fmt.Sprintf("内存已用 %s / %s（%.1f%%）", formatMemGB(*h.CurrentMemUsedGiB), formatMemGB(*h.MemTotalGiB), *h.CurrentMemUsedPct))
	} else if h.MinMemAvailGiB != nil {
		parts = append(parts, fmt.Sprintf("可用内存 %.2f GB", *h.MinMemAvailGiB))
	}
	if len(parts) == 0 {
		return "暂无路由器健康采样。"
	}
	return "路由器状态：" + strings.Join(parts, "，") + "。"
}

func buildLocalQueueSummary(rep metrics.ReplayReport) string {
	var parts []string
	if rep.Health.SampleCount > 0 {
		parts = append(parts, strings.TrimSuffix(buildLocalHealthSentence(rep.Health), "。"))
	}
	for _, qi := range rep.Queues.Interfaces {
		if qi.DropsDelta > 0 || qi.MaxBacklogPkts > 0 {
			parts = append(parts, fmt.Sprintf("%s 队列丢包 +%d、最大积压 %d 包", qi.Ifname, qi.DropsDelta, qi.MaxBacklogPkts))
		}
	}
	if len(rep.Queues.Interfaces) > 0 && len(parts) <= 1 {
		parts = append(parts, "出口队列畅通，无丢包和积压")
	}
	if rep.Queues.CTMin != nil && rep.Queues.CTMax != nil {
		parts = append(parts, fmt.Sprintf("连接数 %d–%d / %d", *rep.Queues.CTMin, *rep.Queues.CTMax, rep.Queues.CTLimit))
	}
	if len(parts) == 0 {
		return "暂无系统负载或队列数据。"
	}
	return strings.Join(parts, "；") + "。"
}

func buildLocalCompareSummary(rep metrics.ReplayReport) string {
	if len(rep.Interfaces) == 0 {
		return "暂无可对比的接口数据。"
	}
	var parts []string
	for i, is := range rep.Interfaces {
		if i >= 5 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s 下行 %s / 上行 %s（E%d）", is.Meta.Code, metrics.FormatBytes(is.DownBytes), metrics.FormatBytes(is.UpBytes), i+1))
	}
	return "各观测层独立统计如下（严禁跨层相加）：" + strings.Join(parts, "；") + "。"
}

func sanitizeFactFields(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		switch k {
		case "route":
			switch v {
			case "DIRECT", "PROXY", "MIXED", "REJECT":
				out[k] = v
			}
		case "action":
			switch v {
			case "established", "attempt", "blocked_dns":
				out[k] = v
			}
		case "upload_mib", "baseline_median_mib", "ratio", "window_min", "valid_history_windows",
			"coverage_pct", "new_destination", "destination_bytes_known", "malware_confirmed",
			"duration_s", "expected_max_s", "valid_seconds", "history_windows", "binding_match",
			"traffic_observed", "failures", "baseline_ms", "elapsed_ms", "idle_ms", "capacity_mbps",
			"new_targets", "historical_p95", "listed", "mounted", "read_write", "distinct_from_root",
			"free_gib", "data_dir_mib", "drops_delta", "backlog_pkts", "overlimits_delta",
			"cpu_busy_pct", "temp_c", "mem_avail_mib", "conntrack_pct", "current_ms",
			"late_night", "correlated", "upload_multiple", "dst_port", "hit_count",
			"threat_hit_count", "periodic_buckets", "distinct_hours", "new_unknown_targets_15m",
			"unfamiliar_high_freq":
			switch v.(type) {
			case int, int64, float64, bool:
				out[k] = v
			}
		}
	}
	return out
}

func anonymizeSubject(alias string) string {
	switch strings.ToUpper(strings.TrimSpace(alias)) {
	case "WAN", "PROXY", "DIRECT", "GAME", "LAN", "GATEWAY", "A", "B":
		return strings.ToUpper(strings.TrimSpace(alias))
	default:
		return "A"
	}
}

func validEvidenceIDSlice(facts []SanitizedFact) []string {
	ids := make([]string, 0, len(facts))
	for _, f := range facts {
		ids = append(ids, f.ID)
	}
	sort.Strings(ids)
	return ids
}

func buildCacheKey(endpoint, model string, isSynthetic bool, payloadBytes []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(endpoint))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(model))
	_, _ = h.Write([]byte("|"))
	if isSynthetic {
		_, _ = h.Write([]byte("synthetic|"))
	} else {
		_, _ = h.Write([]byte("live|"))
	}
	_, _ = h.Write(payloadBytes)
	return hex.EncodeToString(h.Sum(nil))
}

var reqSeq atomic.Uint64

func makeRequestID(now time.Time, endpoint string, payload []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte(fmt.Sprintf("%d|%d|%s|", now.UnixNano(), reqSeq.Add(1), endpoint)))
	_, _ = h.Write(payload)
	return "req-" + hex.EncodeToString(h.Sum(nil))[:12]
}

func containsAny(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func safeValidIntervals(w *metrics.InterfaceSummary) int {
	if w == nil {
		return 0
	}
	return w.ValidIntervals
}

func safeValidSec(w *metrics.InterfaceSummary) float64 {
	if w == nil {
		return 0
	}
	return w.TotalValidSec
}

func safeCoverage(w *metrics.InterfaceSummary) float64 {
	if w == nil {
		return 0
	}
	return w.CoveragePct
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round6(v float64) float64 { return math.Round(v*1000000) / 1000000 }
