package assistant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const OfficialDeepSeekChatURL = "https://api.deepseek.com/chat/completions"

type ProviderRequest struct {
	Model           string
	SystemPrompt    string
	UserPayloadJSON string
	MaxOutputTokens int
	ThinkingMode    string // "disabled" or "default"
}

type ProviderUsage struct {
	PromptTokens     int  `json:"prompt_tokens"`
	CachedTokens     int  `json:"cached_tokens"`
	CompletionTokens int  `json:"completion_tokens"`
	ReasoningTokens  int  `json:"reasoning_tokens"`
	TotalTokens      int  `json:"total_tokens"`
	HasUsage         bool `json:"has_usage"`
}

type ProviderResponse struct {
	Model        string
	Content      string
	FinishReason string
	Usage        ProviderUsage
}

type ProviderError struct {
	Category   string // auth_error, rate_limited, upstream_5xx, timeout, truncated, empty_content, network_error, bad_response
	HTTPStatus int
	Uncertain  bool // true when billing is uncertain (e.g. timeout) -> retain reserved cost
	Message    string
}

func (e *ProviderError) Error() string {
	return fmt.Sprintf("%s (http=%d): %s", e.Category, e.HTTPStatus, e.Message)
}

type Provider interface {
	Name() string
	Complete(ctx context.Context, req ProviderRequest) (*ProviderResponse, error)
}

// DeepSeekProvider calls the official DeepSeek Chat Completions API.
// Zero automatic retries, no cross-origin redirects, API key read only on demand from backend file.
type DeepSeekProvider struct {
	endpoint   string
	keyReader  func() (string, error)
	httpClient *http.Client
}

func NewDeepSeekProvider(keyReader func() (string, error), timeout time.Duration) *DeepSeekProvider {
	return NewDeepSeekProviderWithEndpoint(OfficialDeepSeekChatURL, keyReader, timeout)
}

// NewDeepSeekProviderWithEndpoint allows unit tests (A03/A04/A05) to point at local httptest.Server.
// Production configuration NEVER lets frontend or user input set the URL.
func NewDeepSeekProviderWithEndpoint(endpoint string, keyReader func() (string, error), timeout time.Duration) *DeepSeekProvider {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	client := &http.Client{
		Timeout: timeout,
		// Security rule (Section 7.2): forbid cross-origin redirects carrying Authorization header!
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return errors.New("redirects are disabled for model API requests")
		},
	}
	return &DeepSeekProvider{
		endpoint:   endpoint,
		keyReader:  keyReader,
		httpClient: client,
	}
}

func (p *DeepSeekProvider) Name() string {
	if strings.Contains(p.endpoint, "deepseek") {
		return "deepseek_chat"
	}
	return "openai_compatible"
}

type dsMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type dsThinking struct {
	Type string `json:"type"`
}

type dsResponseFormat struct {
	Type string `json:"type"`
}

type dsChatRequest struct {
	Model          string            `json:"model"`
	Messages       []dsMessage       `json:"messages"`
	MaxTokens      int               `json:"max_tokens,omitempty"`
	Stream         bool              `json:"stream"`
	Temperature    float64           `json:"temperature"`
	ResponseFormat *dsResponseFormat `json:"response_format,omitempty"`
	Thinking       *dsThinking       `json:"thinking,omitempty"`
}

type dsChatResponse struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Index        int    `json:"index"`
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Role             string `json:"role"`
			Content          string `json:"content"`
			ReasoningContent string `json:"reasoning_content"`
		} `json:"message"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens          int `json:"prompt_tokens"`
		PromptCacheHitTokens  int `json:"prompt_cache_hit_tokens"`
		PromptCacheMissTokens int `json:"prompt_cache_miss_tokens"`
		CompletionTokens      int `json:"completion_tokens"`
		TotalTokens           int `json:"total_tokens"`
		PromptTokensDetails   *struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionTokensDetails *struct {
			ReasoningTokens int `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
}

func (p *DeepSeekProvider) Complete(ctx context.Context, req ProviderRequest) (*ProviderResponse, error) {
	isLocal := strings.HasPrefix(p.endpoint, "http://127.0.0.1") || strings.HasPrefix(p.endpoint, "http://localhost")
	var apiKey string
	if p.keyReader != nil {
		k, err := p.keyReader()
		if err != nil {
			if !isLocal {
				return nil, &ProviderError{Category: "auth_error", Message: "无法读取后端 API 密钥文件"}
			}
		} else {
			apiKey = k
		}
	} else if !isLocal {
		return nil, &ProviderError{Category: "auth_error", Message: "API key reader not configured"}
	}

	// Hard privacy audit on outbound user payload before building HTTP request.
	if err := AuditOutboundJSON([]byte(req.UserPayloadJSON)); err != nil {
		return nil, &ProviderError{Category: "privacy_blocked", Message: err.Error()}
	}

	bodyObj := dsChatRequest{
		Model: req.Model,
		Messages: []dsMessage{
			{Role: "system", Content: req.SystemPrompt},
			{Role: "user", Content: req.UserPayloadJSON},
		},
		MaxTokens:      req.MaxOutputTokens,
		Stream:         false,
		Temperature:    0.1,
		ResponseFormat: &dsResponseFormat{Type: "json_object"},
	}
	if req.ThinkingMode == "disabled" && strings.Contains(p.endpoint, "deepseek") {
		bodyObj.Thinking = &dsThinking{Type: "disabled"}
	}

	payloadBytes, err := json.Marshal(bodyObj)
	if err != nil {
		return nil, &ProviderError{Category: "bad_request", Message: err.Error()}
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(payloadBytes))
	if err != nil {
		return nil, &ProviderError{Category: "bad_request", Message: err.Error()}
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		cat := "network_error"
		uncertain := false
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") || strings.Contains(strings.ToLower(err.Error()), "deadline") {
			cat = "timeout"
			uncertain = true // Timeout: retain reserved cost for reconciliation!
		}
		return nil, &ProviderError{Category: cat, Uncertain: uncertain, Message: ScrubLogText(err.Error())}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, &ProviderError{Category: "network_error", HTTPStatus: resp.StatusCode, Uncertain: true, Message: "读取响应失败"}
	}

	if resp.StatusCode != http.StatusOK {
		cat := "upstream_error"
		switch {
		case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
			cat = "auth_error"
		case resp.StatusCode == http.StatusPaymentRequired:
			cat = "insufficient_balance"
		case resp.StatusCode == http.StatusTooManyRequests:
			cat = "rate_limited"
		case resp.StatusCode >= 500:
			cat = "upstream_5xx"
		case resp.StatusCode == http.StatusBadRequest:
			cat = "bad_request"
		}
		return nil, &ProviderError{
			Category:   cat,
			HTTPStatus: resp.StatusCode,
			Uncertain:  false,
			Message:    fmt.Sprintf("服务商返回 HTTP %d（已脱敏，未自动重试）", resp.StatusCode),
		}
	}

	var parsed dsChatResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, &ProviderError{Category: "bad_response", HTTPStatus: resp.StatusCode, Uncertain: true, Message: "响应 JSON 解析失败"}
	}
	if len(parsed.Choices) == 0 {
		return nil, &ProviderError{Category: "empty_content", HTTPStatus: resp.StatusCode, Uncertain: true, Message: "模型响应缺少 choices"}
	}
	ch := parsed.Choices[0]
	content := strings.TrimSpace(ch.Message.Content)
	if ch.FinishReason == "length" {
		return nil, &ProviderError{Category: "truncated", HTTPStatus: resp.StatusCode, Uncertain: true, Message: "模型输出因 max_tokens 截断，按失败回退本地"}
	}
	if content == "" {
		return nil, &ProviderError{Category: "empty_content", HTTPStatus: resp.StatusCode, Uncertain: true, Message: "模型返回空内容，按失败回退本地"}
	}

	out := &ProviderResponse{
		Model:        parsed.Model,
		Content:      content,
		FinishReason: ch.FinishReason,
	}
	if out.Model == "" {
		out.Model = req.Model
	}
	if parsed.Usage != nil && (parsed.Usage.PromptTokens > 0 || parsed.Usage.CompletionTokens > 0 || parsed.Usage.TotalTokens > 0) {
		cached := parsed.Usage.PromptCacheHitTokens
		if cached == 0 && parsed.Usage.PromptTokensDetails != nil {
			cached = parsed.Usage.PromptTokensDetails.CachedTokens
		}
		reasoning := 0
		if parsed.Usage.CompletionTokensDetails != nil {
			reasoning = parsed.Usage.CompletionTokensDetails.ReasoningTokens
		}
		out.Usage = ProviderUsage{
			PromptTokens:     parsed.Usage.PromptTokens,
			CachedTokens:     cached,
			CompletionTokens: parsed.Usage.CompletionTokens,
			ReasoningTokens:  reasoning,
			TotalTokens:      parsed.Usage.TotalTokens,
			HasUsage:         true,
		}
	}
	return out, nil
}

// OfflineProvider never makes external requests.
type OfflineProvider struct{}

func (OfflineProvider) Name() string { return "offline" }

func (OfflineProvider) Complete(ctx context.Context, req ProviderRequest) (*ProviderResponse, error) {
	return nil, &ProviderError{Category: "offline_mode", Message: "当前处于离线适配器模式，仅返回本地摘要"}
}
