// Package webhook 负责向用户配置的地址推送事件通知，
// 出站请求一律经过 SSRF 防护。
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"kiro-manager/internal/httpx"
	"kiro-manager/internal/idgen"
	"kiro-manager/internal/store"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Payload struct {
	Event           string `json:"event"`
	EventID         string `json:"event_id"`
	PurchaseOrderID string `json:"purchase_order_id,omitempty"`
	Message         string `json:"message"`
	Dead            int    `json:"dead,omitempty"`
	NewKeys         int    `json:"new_keys,omitempty"`
}

type Task struct {
	UserID   string
	UserName string
	// PoolID 是触发本次通知的母号；全死事件涉及多个母号时用逗号连接，
	// 测试推送为空。仅用于投递记录的归属与筛选。
	PoolID     string
	WebhookURL string
	Payload    Payload
}

func Client() *http.Client {
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: httpx.SafeTransport(),
		// 由 PushWebhook 手动处理跳转：每个新地址都重新执行 URL 与 DNS/IP
		// 校验，并继续使用 POST 发送原始 JSON，避免 301/302 把请求改成 GET。
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

const maxWebhookRedirects = 3

func Push(client *http.Client, webhookURL string, payload Payload) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	currentURL, err := ValidateURL(webhookURL)
	if err != nil {
		return err
	}
	if currentURL == "" {
		return fmt.Errorf("webhook URL 为空")
	}

	for redirects := 0; ; redirects++ {
		req, err := http.NewRequest(http.MethodPost, currentURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Kiro-Manager-Webhook/1.0")

		resp, err := client.Do(req)
		if err != nil {
			return err
		}

		// 先限制并清空响应体，保证连接可复用且避免大响应占用内存。
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			if redirects >= maxWebhookRedirects {
				return fmt.Errorf("webhook 重定向次数超过 %d 次", maxWebhookRedirects)
			}
			location := resp.Header.Get("Location")
			if location == "" {
				return fmt.Errorf("webhook 返回 %d，但没有 Location", resp.StatusCode)
			}
			next, err := req.URL.Parse(location)
			if err != nil {
				return fmt.Errorf("webhook 重定向地址无效: %w", err)
			}
			currentURL, err = ValidateURL(next.String())
			if err != nil {
				return fmt.Errorf("webhook 重定向被拒绝: %w", err)
			}
			continue
		}

		return fmt.Errorf("webhook 返回 %d", resp.StatusCode)
	}
}

// deliverOnce 执行一次推送并把结果写入投递记录（webhook_logs），
// 成功失败都记，重试的每一次尝试各占一行。
func deliverOnce(st *store.Store, task Task, attempt int) error {
	start := time.Now()
	err := Push(Client(), task.WebhookURL, task.Payload)

	entry := store.WebhookLog{
		PoolID:     task.PoolID,
		Event:      task.Payload.Event,
		EventID:    task.Payload.EventID,
		UserID:     task.UserID,
		UserName:   task.UserName,
		Target:     LogTarget(task.WebhookURL),
		Attempt:    attempt,
		Status:     "ok",
		DurationMs: int(time.Since(start).Milliseconds()),
	}
	if err != nil {
		entry.Status = "fail"
		entry.Error = err.Error()
	}
	if body, mErr := json.Marshal(task.Payload); mErr == nil {
		entry.Payload = string(body)
	}
	if logErr := st.AddWebhookLog(entry); logErr != nil {
		log.Printf("[webhook] 写入投递记录失败: %v", logErr)
	}
	return err
}

// DeliverOnce 同步执行一次推送并记录投递日志，供测试推送等一次性场景使用。
func DeliverOnce(st *store.Store, task Task) error {
	return deliverOnce(st, task, 1)
}

func pushWithRetry(store *store.Store, task Task) {
	for attempt := range 3 {
		if err := deliverOnce(store, task, attempt+1); err != nil {
			log.Printf("[webhook] 推送失败 %s (第%d次): %v", task.UserName, attempt+1, err)
			time.Sleep(time.Duration(3+attempt*5) * time.Second)
			continue
		}
		log.Printf("[webhook] 已通知 %s: %s", task.UserName, task.Payload.Event)
		return
	}
	log.Printf("[webhook] 推送最终失败 %s，已重试 3 次", task.UserName)
	store.AddSysLog("system", "", fmt.Sprintf("webhook 推送失败: %s → %s (重试3次)", task.UserName, task.Payload.Event))
}

// NotifyAllDead 向所有配置了 webhook 的用户推送全死事件。
// poolIDs 是本轮死亡的母号，写入投递记录供按母号筛选。
func NotifyAllDead(store *store.Store, poolIDs []string, deadCount int) {
	users, err := store.ListUsers()
	if err != nil {
		return
	}
	poolID := strings.Join(poolIDs, ",")
	for _, u := range users {
		if u.WebhookURL == "" || u.IsAdmin {
			continue
		}
		eventID := idgen.ID()
		go pushWithRetry(store, Task{
			UserID:     u.ID,
			UserName:   u.Name,
			PoolID:     poolID,
			WebhookURL: u.WebhookURL,
			Payload: Payload{
				Event:   "all_keys_dead",
				EventID: eventID,
				Message: fmt.Sprintf("本轮全部 %d 个 Key 已失效，系统正在自动补充新账号", deadCount),
				Dead:    deadCount,
			},
		})
	}
}

// NotifyNewKeys 向所有配置了 webhook 的用户推送补货事件。
// poolID 是本轮开号使用的母号，写入投递记录供按母号筛选。
func NotifyNewKeys(store *store.Store, poolID string, newCount int) {
	users, err := store.ListUsers()
	if err != nil {
		return
	}
	for _, u := range users {
		if u.WebhookURL == "" || u.IsAdmin {
			continue
		}
		orderID := idgen.ID()
		go pushWithRetry(store, Task{
			UserID:     u.ID,
			UserName:   u.Name,
			PoolID:     poolID,
			WebhookURL: u.WebhookURL,
			Payload: Payload{
				Event:           "new_keys_available",
				EventID:         orderID,
				PurchaseOrderID: orderID,
				Message:         fmt.Sprintf("新一轮 %d 个 Key 已就绪；自动提取时请把 purchase_order_id 原样传给 /api/my/purchase", newCount),
				NewKeys:         newCount,
			},
		})
	}
}

func ValidateURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > 2048 {
		return "", fmt.Errorf("Webhook URL 过长")
	}
	u, err := url.ParseRequestURI(raw)
	if err != nil {
		return "", fmt.Errorf("无效的 URL 格式")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("Webhook URL 必须以 http:// 或 https:// 开头")
	}
	if u.User != nil {
		return "", fmt.Errorf("Webhook URL 不允许包含用户名或密码")
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("Webhook URL 缺少主机名")
	}
	// SSRF 防护：拒绝指向内网 / 回环 / 链路本地（含云元数据 169.254.169.254）的目标。
	// 字面量 IP 直接判定；域名则解析后逐个 IP 校验。运行时的拨号防护
	// （webhook.go 的 safeTransport）再次校验，以抵御 DNS rebinding。
	if ip := net.ParseIP(host); ip != nil {
		if httpx.IsDisallowedIP(ip) {
			return "", fmt.Errorf("Webhook URL 不允许指向内网或本机地址")
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addrs) == 0 {
			return "", fmt.Errorf("无法解析 Webhook 主机名")
		}
		for _, addr := range addrs {
			if httpx.IsDisallowedIP(addr.IP) {
				return "", fmt.Errorf("Webhook URL 不允许指向内网或本机地址")
			}
		}
	}
	return u.String(), nil
}

func LogTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[invalid webhook URL]"
	}
	return u.Scheme + "://" + u.Host
}
