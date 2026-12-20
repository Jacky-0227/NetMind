package threat

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Feed defines a free public offline IP/CIDR threat intelligence list downloaded directly to R4S.
// Zero user data or household browsing history is ever sent to any feed provider.
type Feed struct {
	Name string
	File string
	URL  string
}

var DefaultFeeds = []Feed{
	{Name: "FeodoTracker", File: "feodotracker.txt", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"},
	{Name: "SpamhausDROP", File: "spamhaus_drop.txt", URL: "https://www.spamhaus.org/drop/drop.txt"},
	{Name: "EmergingThreats", File: "emergingthreats.txt", URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"},
	{Name: "BinaryDefense", File: "binarydefense.txt", URL: "https://www.binarydefense.com/banlist.txt"},
	{Name: "BlocklistDE", File: "blocklist_de.txt", URL: "https://lists.blocklist.de/lists/strongips.txt"},
}

type SourceStatus struct {
	Name      string `json:"name"`
	Count     int    `json:"count"`
	UpdatedAt int64  `json:"updated_at"`
	Error     string `json:"error,omitempty"`
}

type Status struct {
	Ready       bool           `json:"ready"`
	SourceCount int            `json:"source_count"`
	IPCount     int            `json:"ip_count"`
	CIDRCount   int            `json:"cidr_count"`
	TotalCount  int            `json:"total_count"`
	UpdatedAt   int64          `json:"updated_at"`
	Refreshing  bool           `json:"refreshing"`
	Sources     []SourceStatus `json:"sources"`
}

type cidrEntry struct {
	prefix netip.Prefix
	source string
}

type Engine struct {
	mu         sync.RWMutex
	dir        string
	extraDirs  []string
	feeds      []Feed
	ips        map[uint32][]string
	cidrs      []cidrEntry
	status     Status
	refreshing bool
	client     *http.Client
}

func NewEngine(dir string, extraDirs ...string) *Engine {
	e := &Engine{
		dir:       dir,
		extraDirs: extraDirs,
		feeds:     DefaultFeeds,
		ips:       map[uint32][]string{},
		client:    &http.Client{Timeout: 12 * time.Second},
	}
	e.Reload()
	return e
}

func ipToUint32(a netip.Addr) (uint32, bool) {
	if !a.Is4() {
		return 0, false
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:]), true
}

func addSource(list []string, src string) []string {
	for _, s := range list {
		if s == src {
			return list
		}
	}
	return append(list, src)
}

func parseLine(raw string) (netip.Addr, netip.Prefix, bool, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
		return netip.Addr{}, netip.Prefix{}, false, false
	}
	if i := strings.IndexAny(line, ";#"); i >= 0 {
		line = strings.TrimSpace(line[:i])
	}
	if line == "" {
		return netip.Addr{}, netip.Prefix{}, false, false
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return netip.Addr{}, netip.Prefix{}, false, false
	}
	tok := strings.Trim(fields[0], ",\"'")
	if strings.Contains(tok, "/") {
		if p, err := netip.ParsePrefix(tok); err == nil && p.Addr().Is4() && p.Bits() >= 8 {
			return netip.Addr{}, p.Masked(), false, true
		}
		return netip.Addr{}, netip.Prefix{}, false, false
	}
	if a, err := netip.ParseAddr(tok); err == nil && a.Is4() {
		return a, netip.Prefix{}, true, false
	}
	return netip.Addr{}, netip.Prefix{}, false, false
}

func loadTextFeed(path, source string, ips map[uint32][]string, cidrs *[]cidrEntry) (int, int64) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, 0
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 16*1024), 256*1024)
	count := 0
	for sc.Scan() {
		a, p, isIP, isCIDR := parseLine(sc.Text())
		if isIP {
			if u, ok := ipToUint32(a); ok {
				ips[u] = addSource(ips[u], source)
				count++
			}
		} else if isCIDR {
			*cidrs = append(*cidrs, cidrEntry{prefix: p, source: source})
			count++
		}
	}
	return count, st.ModTime().Unix()
}

func loadJSONList(path string, now int64, ips map[uint32][]string) (string, int, int64) {
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 2*1024*1024 {
		return "", 0, 0
	}
	var doc struct {
		Source    string   `json:"source"`
		Updated   int64    `json:"updated"`
		Expires   int64    `json:"expires"`
		Addresses []string `json:"addresses"`
	}
	if json.Unmarshal(b, &doc) != nil || doc.Source == "" || len(doc.Addresses) == 0 {
		return "", 0, 0
	}
	if doc.Expires > 0 && doc.Expires < now {
		return "", 0, 0
	}
	count := 0
	for _, raw := range doc.Addresses {
		if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && a.Is4() {
			if u, ok := ipToUint32(a); ok {
				ips[u] = addSource(ips[u], doc.Source)
				count++
			}
		}
	}
	return doc.Source, count, doc.Updated
}

// Reload parses all cached local threat-intel lists into RAM without making any network calls.
func (e *Engine) Reload() Status {
	now := time.Now().Unix()
	ips := make(map[uint32][]string, 4096)
	var cidrs []cidrEntry
	var sources []SourceStatus
	var latest int64

	prevErrs := map[string]string{}
	e.mu.RLock()
	for _, s := range e.status.Sources {
		if s.Error != "" {
			prevErrs[s.Name] = s.Error
		}
	}
	e.mu.RUnlock()

	if e.dir != "" {
		for _, feed := range e.feeds {
			p := filepath.Join(e.dir, feed.File)
			cnt, mod := loadTextFeed(p, feed.Name, ips, &cidrs)
			ss := SourceStatus{Name: feed.Name, Count: cnt, UpdatedAt: mod, Error: prevErrs[feed.Name]}
			if cnt > 0 {
				ss.Error = ""
				if mod > latest {
					latest = mod
				}
			}
			sources = append(sources, ss)
		}
	}

	seenCustom := map[string]bool{}
	dirs := append([]string{e.dir}, e.extraDirs...)
	for _, d := range dirs {
		if d == "" {
			continue
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".json") {
				continue
			}
			full := filepath.Join(d, ent.Name())
			if seenCustom[full] {
				continue
			}
			seenCustom[full] = true
			src, cnt, upd := loadJSONList(full, now, ips)
			if src != "" && cnt > 0 {
				sources = append(sources, SourceStatus{Name: src, Count: cnt, UpdatedAt: upd})
				if upd > latest {
					latest = upd
				}
			}
		}
	}

	activeSources := 0
	for _, s := range sources {
		if s.Count > 0 {
			activeSources++
		}
	}

	e.mu.Lock()
	e.ips = ips
	e.cidrs = cidrs
	e.status = Status{
		Ready:       len(ips)+len(cidrs) > 0,
		SourceCount: activeSources,
		IPCount:     len(ips),
		CIDRCount:   len(cidrs),
		TotalCount:  len(ips) + len(cidrs),
		UpdatedAt:   latest,
		Refreshing:  e.refreshing,
		Sources:     sources,
	}
	st := e.status
	e.mu.Unlock()
	return st
}

// Refresh downloads all default public feeds atomically to local storage and reloads in RAM.
func (e *Engine) Refresh(ctx context.Context) Status {
	if e.dir == "" {
		return e.Status()
	}
	e.mu.Lock()
	if e.refreshing {
		st := e.status
		e.mu.Unlock()
		return st
	}
	e.refreshing = true
	e.status.Refreshing = true
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		e.refreshing = false
		e.status.Refreshing = false
		e.mu.Unlock()
	}()

	_ = os.MkdirAll(e.dir, 0750)
	errs := map[string]string{}
	for _, feed := range e.feeds {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, feed.URL, nil)
		if err != nil {
			errs[feed.Name] = "请求构造失败"
			continue
		}
		req.Header.Set("User-Agent", "NetMind-R4S-ThreatIntel/0.4")
		resp, err := e.client.Do(req)
		if err != nil {
			errs[feed.Name] = "拉取超时或网络受限"
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
		resp.Body.Close()
		if readErr != nil || resp.StatusCode != 200 || len(body) < 32 {
			errs[feed.Name] = "源返回异常"
			continue
		}
		// Validate that feed contains at least 1 valid IPv4/CIDR entry before overwriting cache.
		valid := 0
		sc := bufio.NewScanner(strings.NewReader(string(body)))
		for sc.Scan() {
			if _, _, isIP, isCIDR := parseLine(sc.Text()); isIP || isCIDR {
				valid++
				break
			}
		}
		if valid < 1 {
			errs[feed.Name] = "内容校验未通过"
			continue
		}
		dst := filepath.Join(e.dir, feed.File)
		tmp := dst + ".tmp"
		if err := os.WriteFile(tmp, body, 0640); err == nil {
			_ = os.Rename(tmp, dst)
		}
	}

	st := e.Reload()
	e.mu.Lock()
	for i := range e.status.Sources {
		if msg := errs[e.status.Sources[i].Name]; msg != "" {
			e.status.Sources[i].Error = msg
		}
	}
	e.status.Refreshing = false
	st = e.status
	e.mu.Unlock()
	return st
}

// Lookup checks an IPv4 address purely in local RAM and returns matching source names.
func (e *Engine) Lookup(ip string) []string {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !a.Is4() {
		return nil
	}
	u, ok := ipToUint32(a)
	if !ok {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []string
	if srcs, exists := e.ips[u]; exists {
		out = append(out, srcs...)
	}
	for _, c := range e.cidrs {
		if c.prefix.Contains(a) {
			out = addSource(out, c.source)
		}
	}
	if len(out) > 1 {
		sort.Strings(out)
	}
	return out
}

func (e *Engine) Status() Status {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st := e.status
	st.Sources = append([]SourceStatus(nil), e.status.Sources...)
	return st
}

// IsPublicIPv4 reports whether ip is a routable public IPv4 address (excludes RFC1918, loopback, Fake-IP 198.18/15, multicast).
func IsPublicIPv4(ip string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !a.Is4() {
		return false
	}
	b := a.As4()
	if b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 {
		return false
	}
	if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
		return false // CGNAT
	}
	if b[0] == 169 && b[1] == 254 {
		return false // link-local
	}
	if b[0] == 172 && b[1] >= 16 && b[1] <= 31 {
		return false
	}
	if b[0] == 192 && b[1] == 168 {
		return false
	}
	if b[0] == 198 && (b[1] == 18 || b[1] == 19) {
		return false // OpenClash Fake-IP
	}
	return true
}

type suffixRule struct {
	suffix  string
	service string
}

var knownServices = []suffixRule{
	{".dewu.com", "得物"}, {".3gppnetwork.org", "移动运营商网络"},
	{".weixin.qq.com", "腾讯"}, {".qq.com", "腾讯"}, {".qpic.cn", "腾讯"}, {".tencent.com", "腾讯"}, {".wechat.com", "腾讯"}, {".gtimg.cn", "腾讯"}, {".myqcloud.com", "腾讯云"},
	{".apple.com", "苹果"}, {".icloud.com", "苹果"}, {".icloud-content.com", "苹果"}, {".mzstatic.com", "苹果"}, {".cdn-apple.com", "苹果"},
	{".bytedance.com", "字节跳动"}, {".douyin.com", "字节跳动"}, {".snssdk.com", "字节跳动"}, {".byteimg.com", "字节跳动"}, {".pstatp.com", "字节跳动"}, {".toutiao.com", "字节跳动"}, {".tiktokv.com", "字节跳动"},
	{".heytapmobi.com", "OPPO"}, {".oppomobile.com", "OPPO"}, {".oppo.com", "OPPO"}, {".coloros.com", "OPPO"}, {".nearme.com.cn", "OPPO"}, {".oneplus.com", "一加/OPPO"},
	{".xiaomi.com", "小米"}, {".mi.com", "小米"}, {".miui.com", "小米"}, {".xiaomi.net", "小米"},
	{".huawei.com", "华为"}, {".hicloud.com", "华为"}, {".dbankcloud.com", "华为"}, {".vmall.com", "华为"},
	{".vivo.com.cn", "vivo"}, {".vivoglobal.com", "vivo"},
	{".google.com", "Google"}, {".googleapis.com", "Google"}, {".gstatic.com", "Google"}, {".googlevideo.com", "YouTube"}, {".youtube.com", "YouTube"}, {".gvt1.com", "Google"}, {".gvt2.com", "Google"},
	{".cloudflare.com", "Cloudflare"}, {".cloudflare-dns.com", "Cloudflare"}, {".workers.dev", "Cloudflare"},
	{".xboxlive.com", "微软 / Xbox"}, {".xbox.com", "微软 / Xbox"}, {".microsoft.com", "微软"}, {".msedge.net", "微软"}, {".live.com", "微软"}, {".office.com", "微软"}, {".windowsupdate.com", "微软"},
	{".steampowered.com", "Steam"}, {".steamcontent.com", "Steam"}, {".steamserver.net", "Steam"}, {".valvesoftware.com", "Steam"},
	{".taobao.com", "阿里"}, {".tmall.com", "阿里"}, {".alipay.com", "阿里"}, {".alicdn.com", "阿里"}, {".aliyuncs.com", "阿里云"}, {".alibaba.com", "阿里"}, {".amap.com", "高德"},
	{".bilibili.com", "哔哩哔哩"}, {".hdslb.com", "哔哩哔哩"}, {".bilivideo.com", "哔哩哔哩"}, {".biliapi.net", "哔哩哔哩"},
	{".baidu.com", "百度"}, {".bdstatic.com", "百度"}, {".bcebos.com", "百度云"},
	{".jd.com", "京东"}, {".360buyimg.com", "京东"},
	{".163.com", "网易"}, {".126.net", "网易"}, {".netease.com", "网易"},
	{".xiaohongshu.com", "小红书"}, {".xhscdn.com", "小红书"},
	{".meituan.com", "美团"}, {".dpfile.com", "美团"},
	{".pinduoduo.com", "拼多多"}, {".yangkeduo.com", "拼多多"},
	{".github.com", "GitHub"}, {".githubusercontent.com", "GitHub"},
	{".openai.com", "OpenAI"}, {".chatgpt.com", "OpenAI"}, {".oaiusercontent.com", "OpenAI"},
	{".anthropic.com", "Anthropic"}, {".claude.ai", "Anthropic"},
	{".amazonaws.com", "AWS"}, {".cloudfront.net", "AWS"},
	{".akamai.net", "Akamai"}, {".akamaiedge.net", "Akamai"}, {".akamaitechnologies.com", "Akamai"},
	{".fastly.net", "Fastly"},
	{".facebook.com", "Meta"}, {".fbcdn.net", "Meta"}, {".instagram.com", "Meta"}, {".whatsapp.net", "Meta"},
	{".telegram.org", "Telegram"}, {".t.me", "Telegram"},
	{".x.com", "X"}, {".twitter.com", "X"}, {".twimg.com", "X"},
	{".discord.com", "Discord"}, {".discordapp.com", "Discord"},
	{".189.cn", "中国电信"}, {".10086.cn", "中国移动"}, {".10010.com", "中国联通"},
	{".ntp.org", "NTP 校时"},
}

// ClassifyHost maps a domain/SNI locally to a concise vendor/service label (zero external lookup).
// Returns "" for unrecognized external servers so callers can mark them as unknown external targets.
func ClassifyHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return ""
	}
	dot := "." + h
	for _, r := range knownServices {
		if strings.HasSuffix(dot, r.suffix) {
			return r.service
		}
	}
	return ""
}
