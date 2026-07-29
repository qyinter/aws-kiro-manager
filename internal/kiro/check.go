package kiro

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"kiro-manager/internal/awsx"
	"kiro-manager/internal/config"
	"kiro-manager/internal/idgen"
	"net/http"
	"strings"
	"time"
)

// PaymentDeadPrefix 是 402（订阅欠费/失效）判死消息的前缀。402 跟 403 一样直接
// 判死单个凭证，但母号级别的定罪门槛不同：403 抽 2 个号就够，402 要连续 3 个。
// checker 靠这个前缀区分两种死因，所以消息格式由本包统一持有。
const PaymentDeadPrefix = "402: "

// IsPaymentDead 判断一条死亡原因是不是 402。
func IsPaymentDead(msg string) bool {
	return strings.HasPrefix(msg, PaymentDeadPrefix)
}

func randomKiroMachineID() string {
	b := make([]byte, 16)
	for i := range b {
		b[i] = byte(time.Now().UnixNano()>>(i*4)) ^ byte(i*37)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func CheckAPIKey(apiKey, region string, proxy *config.Proxy) (string, string) {
	if region == "" {
		region = "us-east-1"
	}

	machineID := randomKiroMachineID()
	convID := idgen.UUID()
	contID := idgen.UUID()

	body := map[string]interface{}{
		"conversationState": map[string]interface{}{
			"conversationId": convID,
			"history":        []interface{}{},
			"currentMessage": map[string]interface{}{
				"userInputMessage": map[string]interface{}{
					"content": "hi",
					"origin":  "AI_EDITOR",
					"modelId": "claude-sonnet-4.5",
				},
			},
			"chatTriggerType":     "MANUAL",
			"agentContinuationId": contID,
			"agentTaskType":       "vibe",
		},
	}

	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return "unknown", "构造检测请求失败: " + err.Error()
	}

	generateURL := fmt.Sprintf("https://runtime.%s.kiro.dev/generateAssistantResponse", region)
	req, err := http.NewRequest("POST", generateURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return "unknown", "构造检测请求失败: " + err.Error()
	}

	amzUA := "aws-sdk-js/1.0.39 KiroIDE-0.12.292-" + machineID
	ua := "aws-sdk-js/1.0.39 ua/2.1 os/darwin#25.3.0 lang/js md/nodejs#22.22.0 api/codewhispererstreaming#1.0.3 KiroIDE-0.12.292-" + machineID

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-amzn-codewhisperer-optout", "false")
	req.Header.Set("x-amzn-kiro-agent-mode", "vibe")
	req.Header.Set("x-amz-user-agent", amzUA)
	req.Header.Set("user-agent", ua)
	req.Header.Set("amz-sdk-invocation-id", idgen.ID())
	req.Header.Set("amz-sdk-request", "attempt=1; max=3")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("tokentype", "API_KEY")

	client := &http.Client{Timeout: 15 * time.Second}
	if proxy != nil && proxy.IsSet() {
		client.Transport = proxy.WithSession().Transport()
	}
	resp, err := client.Do(req)
	if err != nil {
		return "unknown", "检测请求失败: " + err.Error()
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil {
		return "unknown", "读取检测响应失败: " + err.Error()
	}

	// 403（无权限）和 402（订阅欠费/失效）都是远端明确否认这个凭证，一律判死。
	// 死因写进消息里：母号级别的定罪门槛按死因区分，见 checker 的抽样逻辑。
	if resp.StatusCode == 403 {
		return "dead", fmt.Sprintf("403: %s", checkErrMessage(respBody))
	}
	if resp.StatusCode == http.StatusPaymentRequired {
		return "dead", PaymentDeadPrefix + checkErrMessage(respBody)
	}

	if resp.StatusCode == http.StatusOK {
		return "active", ""
	}

	// 429、5xx 和其他非预期状态都不能证明凭证存活。返回 unknown，
	// 由调用方只更新检测时间/诊断信息，不改变库存状态。
	return "unknown", fmt.Sprintf("%d: %s", resp.StatusCode, checkErrMessage(respBody))
}

// checkErrMessage 从检测响应里取一句可读的错误：优先 JSON 的 message 字段，
// 没有就退回原始响应体。按 rune 截断，避免把多字节字符切成半个。
func checkErrMessage(body []byte) string {
	var errResp struct {
		Message string `json:"message"`
		Reason  string `json:"reason"`
	}
	if json.Unmarshal(body, &errResp) == nil && errResp.Message != "" {
		return errResp.Message
	}
	s := strings.ToValidUTF8(string(body), "�")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}

// CheckLegacyAPIKey 保留旧版通用检测（用于自定义 test_url 场景，向后兼容）
func CheckLegacyAPIKey(testURL, keyValue, testBody, headerName, headerFmt string) (string, string) {
	return CheckLegacyAPIKeyWithProxy(testURL, keyValue, testBody, headerName, headerFmt, nil)
}

func CheckLegacyAPIKeyWithProxy(testURL, keyValue, testBody, headerName, headerFmt string, proxy *config.Proxy) (string, string) {
	headerVal := strings.ReplaceAll(headerFmt, "{key}", keyValue)

	method := "GET"
	var body io.Reader
	if testBody != "" {
		body = strings.NewReader(testBody)
		method = "POST"
	}

	req, err := http.NewRequest(method, testURL, body)
	if err != nil {
		return "unknown", "构造检测请求失败: " + err.Error()
	}
	req.Header.Set(headerName, headerVal)
	if testBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	client := &http.Client{Timeout: 15 * time.Second}
	if proxy != nil && proxy.IsSet() {
		client.Transport = proxy.WithSession().Transport()
	}
	resp, err := client.Do(req)
	if err != nil {
		return "unknown", "检测请求失败: " + err.Error()
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil {
		return "unknown", "读取检测响应失败: " + err.Error()
	}

	if resp.StatusCode == 403 {
		return "dead", fmt.Sprintf("403: %s", string(respBody))
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return "active", ""
	}
	return "unknown", fmt.Sprintf("%d: %s", resp.StatusCode, strings.ToValidUTF8(string(respBody), "�"))
}

// CheckPoolAccess 用母号凭证查询 Kiro 配额，返回配额明细和该母号是否仍有 Kiro
// 权限。凭证池页面点「配额」和后台巡检判断母号死活走的都是这一个函数，保证
// 两边的判定口径完全一致。
//
// 返回 error 表示「查不出来」（网络、限流、AWS 报错），是不确定状态，调用方
// 绝不能据此判定母号已死——那会把一整个母号的库存误杀。
func CheckPoolAccess(accessKey, secretKey, region string, proxy *config.Proxy) ([]awsx.KiroQuotaResult, bool, error) {
	quotas, err := awsx.NewWithProxy(accessKey, secretKey, region, proxy).GetKiroQuota()
	if err != nil {
		return nil, false, err
	}
	for _, q := range quotas {
		if q.HasKiroAccess {
			return quotas, true, nil
		}
	}
	return quotas, false, nil
}
