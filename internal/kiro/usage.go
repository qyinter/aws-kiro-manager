package kiro

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ── Kiro 额度查询 (getUsageLimits) ──────────────────────────────────
// 完全对齐 ai-relay-go/internal/amazon_q/client.go 的 FetchUsageLimits：
// API Key 认证走 CodeWhisperer REST，Header tokentype=API_KEY。返回累计
// 消耗（currentUsage）与额度上限（usageLimit），供滚动窗口计算消耗速率。

type kiroFreeTrialInfo struct {
	CurrentUsage              float64 `json:"currentUsage"`
	CurrentUsageWithPrecision float64 `json:"currentUsageWithPrecision"`
	UsageLimit                float64 `json:"usageLimit"`
	UsageLimitWithPrecision   float64 `json:"usageLimitWithPrecision"`
	FreeTrialStatus           string  `json:"freeTrialStatus"`
}

type kiroUsageBreakdown struct {
	ResourceType              string             `json:"resourceType"`
	DisplayName               string             `json:"displayName"`
	Unit                      string             `json:"unit"`
	CurrentUsage              float64            `json:"currentUsage"`
	CurrentUsageWithPrecision float64            `json:"currentUsageWithPrecision"`
	UsageLimit                float64            `json:"usageLimit"`
	UsageLimitWithPrecision   float64            `json:"usageLimitWithPrecision"`
	FreeTrialInfo             *kiroFreeTrialInfo `json:"freeTrialInfo"`
}

type UsageLimits struct {
	DaysUntilReset   int `json:"daysUntilReset"`
	SubscriptionInfo *struct {
		SubscriptionTitle string `json:"subscriptionTitle"`
	} `json:"subscriptionInfo"`
	UserInfo *struct {
		Email string `json:"email"`
	} `json:"userInfo"`
	UsageBreakdownList []kiroUsageBreakdown `json:"usageBreakdownList"`
}

// kiroUsageHost 返回 CodeWhisperer REST 主机。仅 us-east-1 有 codewhisperer.
// 主机；其它区域在 q.<region>.amazonaws.com 暴露同一 API
// （codewhisperer.<region> 不解析），与参考实现保持一致。
func kiroUsageHost(region string) string {
	if region == "" || region == "us-east-1" {
		return "codewhisperer.us-east-1.amazonaws.com"
	}
	return fmt.Sprintf("q.%s.amazonaws.com", region)
}

// FetchUsage 查询单个 API Key 的 AGENTIC_REQUEST 额度使用情况。
// 只有 200 返回有效数据；其余状态码一律作为错误返回，由调用方保留上一次采样。
func FetchUsage(apiKey, region string) (*UsageLimits, error) {
	return FetchUsageWithClient(apiKey, region, nil)
}

func FetchUsageWithClient(apiKey, region string, client *http.Client) (*UsageLimits, error) {
	if region == "" {
		region = "us-east-1"
	}
	reqURL := fmt.Sprintf(
		"https://%s/getUsageLimits?isEmailRequired=true&origin=AI_EDITOR&resourceType=AGENTIC_REQUEST",
		kiroUsageHost(region))

	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("构造额度查询请求失败: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("tokentype", "API_KEY")

	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("额度查询请求失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("读取额度响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		snippet := strings.ToValidUTF8(string(body), "�")
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return nil, fmt.Errorf("getUsageLimits 返回 %d: %s", resp.StatusCode, snippet)
	}

	var out UsageLimits
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("解析额度响应失败: %w", err)
	}
	return &out, nil
}

// agenticUsage 提取 AGENTIC_REQUEST 的累计消耗与上限（并入赠送额度），
// 与参考实现 CacheUsageLimits 的口径一致：总量把免费额度也算进去。
// 找不到 AGENTIC_REQUEST 条目时退回列表首项，仍无则 ok=false。
func (u *UsageLimits) AgenticUsage() (used, max float64, ok bool) {
	if u == nil {
		return 0, 0, false
	}
	var e *kiroUsageBreakdown
	for i := range u.UsageBreakdownList {
		if strings.EqualFold(u.UsageBreakdownList[i].ResourceType, "AGENTIC_REQUEST") {
			e = &u.UsageBreakdownList[i]
			break
		}
	}
	if e == nil && len(u.UsageBreakdownList) > 0 {
		e = &u.UsageBreakdownList[0]
	}
	if e == nil {
		return 0, 0, false
	}

	used = e.CurrentUsageWithPrecision
	max = e.UsageLimitWithPrecision
	if e.FreeTrialInfo != nil {
		used += e.FreeTrialInfo.CurrentUsageWithPrecision
		max += e.FreeTrialInfo.UsageLimitWithPrecision
	}
	return used, max, true
}
