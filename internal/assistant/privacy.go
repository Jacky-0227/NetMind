package assistant

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	reIPv4        = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	reIPv6        = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b|(?i)\b(?:[0-9a-f]{1,4}:)*::(?:[0-9a-f]{1,4}:)*[0-9a-f]{0,4}\b`)
	reMAC         = regexp.MustCompile(`(?i)\b(?:(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{2}-){5}[0-9a-f]{2})\b`)
	reSecretToken = regexp.MustCompile(`(?i)(?:sk-[a-z0-9_-]{8,}|bearer\s+[a-z0-9._-]{8,}|token=[a-z0-9._-]{6,}|sub=[a-z0-9._-]{6,}|apikey=[a-z0-9._-]{6,})`)
	reURL         = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
	reDomain      = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|cn|io|me|dev|app|xyz|top|cc|tv|uk|jp|hk|sg|us|de|local|lan|home|arpa)\b`)
	rePromptInj   = regexp.MustCompile(`(?i)(ignore\s+previous|disregard\s+all|system\s+prompt|execute\s+command|run\s+shell|rm\s+-rf|curl\s+|wget\s+|nc\s+|/etc/|uci\s+set|nft\s+|忽略此前指令|执行命令|修改配置)`)
)

// SanitizedPayload is the ONLY outbound data structure permitted to be sent to a cloud model.
// Query and History contain redacted question text. Address lists and device identities stay local.
type SanitizedPayload struct {
	PreviousReply string          `json:"previous_reply,omitempty"`
	Query         string          `json:"query,omitempty"`
	History       []string        `json:"recent_questions,omitempty"`
	Previous      []SanitizedFact `json:"previous_facts,omitempty"`
	Network       map[string]any  `json:"network_now,omitempty"`
	Source        string          `json:"source"` // "synthetic" or "live"
	Intent        string          `json:"intent"`
	WindowMin     int             `json:"window_min,omitempty"`
	TimeSpan      string          `json:"time_span,omitempty"`
	Subject       string          `json:"subject"` // anonymous code: "A", "WAN", "GATEWAY"
	Facts         []SanitizedFact `json:"facts"`
}

type SanitizedFact struct {
	ID     string         `json:"id"`
	Fields map[string]any `json:"fields"`
}

// ScrubLogText removes IPs, MACs, tokens, URLs, domains, and neutralizes injection directives
// so application logs and untrusted fields never leak secrets or sensitive identifiers (A03 & T10).
func ScrubLogText(s string) string {
	s = reSecretToken.ReplaceAllString(s, "[REDACTED_TOKEN]")
	s = reURL.ReplaceAllString(s, "[REDACTED_URL]")
	s = reIPv4.ReplaceAllString(s, "[REDACTED_IP]")
	s = reMAC.ReplaceAllString(s, "[REDACTED_MAC]")
	s = reIPv6.ReplaceAllString(s, "[REDACTED_IPV6]")
	s = reDomain.ReplaceAllString(s, "[REDACTED_DOMAIN]")
	s = rePromptInj.ReplaceAllString(s, "[UNTRUSTED_TEXT]")
	// Strip control characters.
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else if r >= 32 && r != 127 {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// AuditOutboundJSON enforces a hard privacy gate on serialized JSON before ANY cloud HTTP request (A03).
func AuditOutboundJSON(raw []byte) error {
	text := string(raw)
	if m := reSecretToken.FindString(text); m != "" {
		return errors.New("privacy gate blocked outbound payload: secret or subscription token detected")
	}
	if m := reIPv4.FindString(text); m != "" {
		return fmt.Errorf("privacy gate blocked outbound payload: IPv4 address pattern detected")
	}
	if m := reMAC.FindString(text); m != "" {
		return fmt.Errorf("privacy gate blocked outbound payload: MAC address pattern detected")
	}
	if m := reURL.FindString(text); m != "" {
		return fmt.Errorf("privacy gate blocked outbound payload: URL pattern detected")
	}
	if m := reDomain.FindString(text); m != "" {
		return fmt.Errorf("privacy gate blocked outbound payload: domain pattern detected")
	}
	// Check IPv6 while ignoring standard HH:MM:SS timestamps (which only have 2 colons of 2 digits, not hex+colons>2 or ::).
	if containsNonTimeIPv6(text) {
		return fmt.Errorf("privacy gate blocked outbound payload: IPv6 address pattern detected")
	}
	if rePromptInj.MatchString(text) {
		return fmt.Errorf("privacy gate blocked outbound payload: untrusted command/injection text detected")
	}
	return nil
}

func containsNonTimeIPv6(text string) bool {
	matches := reIPv6.FindAllString(text, -1)
	for _, m := range matches {
		// Allow HH:MM:SS timestamps like 20:01:59 (exact pattern NN:NN:NN where all digits).
		if len(m) == 8 && m[2] == ':' && m[5] == ':' && isAllDigits(m[0:2]) && isAllDigits(m[3:5]) && isAllDigits(m[6:8]) {
			continue
		}
		// Allow ISO timestamps like 2026-12-19T20:01:59 (reIPv6 matches 20:01:59 part handled above).
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
