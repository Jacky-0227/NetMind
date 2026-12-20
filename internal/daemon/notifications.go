package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"netmind/internal/store"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

type PushStatus struct {
	Channel string `json:"channel"`
	Ready   bool   `json:"ready"`
	Message string `json:"message"`
	Last    int64  `json:"last"`
}
type notifier struct {
	mu       sync.Mutex
	status   PushStatus
	endpoint string
	recent   map[string]int64
	busy     bool
	wake     func()
}

const notifyPath = "/etc/netmind/secrets/push.url"

var pushID = regexp.MustCompile("^[a-zA-Z0-9_-]{8,128}$")

func parsePush(input string) (string, string, error) {
	s := strings.TrimSpace(input)
	if pushID.MatchString(s) {
		s = "https://api.day.app/" + s
	}
	u, e := url.Parse(s)
	if e == nil && u.Scheme == "https" && u.User == nil && u.RawQuery == "" && u.Fragment == "" {
		id := strings.Trim(u.Path, "/")
		if u.Host == "api.day.app" {
			id, _, _ = strings.Cut(id, "/")
		}
		if pushID.MatchString(id) {
			switch u.Host {
			case "api.day.app":
				return "Bark", "https://api.day.app/" + id, nil
			case "ntfy.sh":
				return "ntfy", "https://ntfy.sh/" + id, nil
			}
		}
	}
	return "", "", errors.New("请使用 Bark 设备密钥、https://api.day.app/密钥 或 https://ntfy.sh/私密主题")
}
func (n *notifier) init() {
	n.recent = make(map[string]int64)
	b, e := os.ReadFile(notifyPath)
	if e != nil {
		return
	}
	name, endpoint, e := parsePush(string(b))
	if e == nil {
		n.endpoint = endpoint
		n.status = PushStatus{Channel: name, Ready: true}
	}
}
func (d *Daemon) PushStatus() PushStatus {
	n := &d.push
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.status
}
func (d *Daemon) ConfigurePush(action, value string) error {
	n := &d.push
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.busy {
		return errors.New("推送正在发送")
	}
	switch action {
	case "disable":
		if err := os.Remove(notifyPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		n.endpoint = ""
		n.status = PushStatus{}
	case "save":
		if st := d.Store(); st != nil && n.endpoint == "" {
			if err := st.ResetQueue(context.Background()); err != nil {
				return err
			}
		}
		name, endpoint, err := parsePush(value)
		if err != nil {
			return err
		}
		if n.endpoint != "" && n.endpoint != endpoint {
			return errors.New("请先解除旧绑定")
		}
		if err = os.WriteFile(notifyPath+".new", []byte(endpoint), 0600); err != nil {
			return err
		}
		if err = os.Rename(notifyPath+".new", notifyPath); err != nil {
			return err
		}
		n.endpoint = endpoint
		n.status = PushStatus{Channel: name, Ready: true, Message: "已保存，可试发"}
	case "test":
		if n.endpoint == "" {
			return errors.New("请先绑定推送地址")
		}
		n.launch("NetMind · R4S 测试通知", nil)
	default:
		return errors.New("未知动作")
	}
	return nil
}

func (n *notifier) incident(i store.IncidentRow) {
	if i.IsSynthetic || i.Status == "reviewed" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.endpoint == "" || n.busy {
		return
	}
	now := time.Now().Unix()
	for k, v := range n.recent {
		if now-v >= 1800 {
			delete(n.recent, k)
		}
	}
	key := i.RuleID + "|" + i.SubjectAlias
	if n.recent[key] > 0 {
		return
	}
	n.recent[key] = now
	n.launch(noticeText(i.RuleID), nil)
}
func (n *notifier) launch(text string, finish func(bool) bool) {
	channel, endpoint := n.status.Channel, n.endpoint
	n.status.Message = "发送中"
	n.busy = true
	go func() {
		ok := deliverPush(&http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, channel, endpoint, text)
		more := finish != nil && finish(ok)
		n.mu.Lock()
		wake := n.wake
		n.wake = nil
		n.busy = false
		n.status.Last = time.Now().Unix()
		n.status.Message = "发送失败，请核对地址与网络"
		if ok {
			n.status.Message = "推送服务已接收"
		}
		n.mu.Unlock()
		if wake != nil && (finish == nil || more) {
			wake()
		}
	}()
}
func deliverPush(client *http.Client, channel, endpoint, text string) bool {
	payload := []byte(text)
	mime := "text/plain; charset=utf-8"
	if channel == "Bark" {
		title := "NetMind"
		body := text
		if t, b, ok := strings.Cut(text, "\n---\n"); ok {
			title = t
			body = b
		}
		payload, _ = json.Marshal(map[string]string{"title": title, "body": body, "group": "NetMind", "device_key": strings.TrimPrefix(endpoint, "https://api.day.app/")})
		endpoint = "https://api.day.app/push"
		mime = "application/json"
	}
	req, e := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, bytes.NewReader(payload))
	if e != nil {
		return false
	}
	req.Header.Set("Content-Type", mime)
	resp, e := client.Do(req)
	if e != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return false
	}
	if channel == "Bark" {
		var b struct{ Code int }
		return json.NewDecoder(resp.Body).Decode(&b) == nil && b.Code == 200
	}
	return true
}

func noticeText(rule string) string {
	name := map[string]string{
		"D01": "发现新设备", "D02": "设备上传偏高", "D03": "短时间大量建立连接",
		"D04": "高频连接陌生外部服务器", "D05": "出现规律性周期连接",
		"S01": "命中本地威胁情报库", "S02": "多维异常关联告警",
		"H01": "采集出现缺口", "H02": "存储写入暂停", "H03": "网关负载偏高",
		"P01": "疑似上行拥塞", "P02": "参考线路变慢或超时", "Q01": "队列丢包或积压",
	}[rule]
	if name == "" {
		return "有新的网络事件"
	}
	return name + " · " + rule
}

func (d *Daemon) formatRichBarkNotice(ctx context.Context, st *store.Store, item store.Notice) string {
	inc, err := st.GetIncident(ctx, item.ID)
	if err != nil || inc == nil {
		return noticeText(item.Rule)
	}
	loc := d.cfg.Location
	if loc == nil {
		loc = time.FixedZone("UTC+8", 8*3600)
	}
	title := "NetMind · 网络提醒"
	switch inc.RuleID {
	case "D02", "D03", "D04", "D05", "S01", "S02":
		title = "NetMind · 可疑网络活动"
	}
	devLabel := inc.SubjectAlias
	if isDeviceTagHex(inc.SubjectAlias) {
		labels := d.DeviceLabels(ctx)
		if lb := labels[inc.SubjectAlias]; lb != "" {
			devLabel = lb
		} else {
			devLabel = "终端 " + inc.SubjectAlias[:5]
		}
	} else if inc.RuleID == "P02" {
		devLabel = d.PathLabel(inc.SubjectAlias)
	} else if inc.SubjectAlias == "gateway" {
		devLabel = "R4S 网关"
	}
	risk := incidentRiskLevel(inc.RuleID, inc.Severity, 0)
	tStr := time.Unix(inc.StartUTCS, 0).In(loc).Format("15:04")
	desc := inc.SummaryLocal
	if len([]rune(desc)) > 96 {
		desc = string([]rune(desc)[:96]) + "…"
	}
	body := fmt.Sprintf("设备：%s\n风险等级：%s\n发现时间：%s\n%s\n已保存相关连接记录及流量统计，建议打开 NetMind 进一步检查。", devLabel, risk, tStr, desc)
	return title + "\n---\n" + body
}

func (d *Daemon) dispatch(ctx context.Context, st *store.Store) {
	n := &d.push
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	if n.endpoint == "" {
		return
	}
	resume := func() { d.dispatch(context.Background(), st) }
	if n.busy {
		n.wake = resume
		return
	}
	items := st.Due(ctx, now.Unix())
	if len(items) == 0 {
		return
	}
	if len(items) > 1 {
		n.wake = resume
	}
	msg := noticeText(items[0].Rule)
	if n.status.Channel == "Bark" {
		msg = d.formatRichBarkNotice(ctx, st, items[0])
	}
	n.launch(msg, func(ok bool) bool {
		return st.FinishNotice(context.Background(), items[:1], ok, time.Now().Unix())
	})
}
