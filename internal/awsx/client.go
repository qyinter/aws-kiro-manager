// Package awsx 是带 SigV4 签名的 AWS 调用底座：封装各个服务端点的
// 请求方式、重试策略与 JSON 取值助手，不掺任何业务逻辑。
package awsx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"kiro-manager/internal/config"
	"kiro-manager/internal/logsafe"
	"net/http"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

type Client struct {
	AccessKey    string
	SecretKey    string
	SessionToken string
	Region       string
	HTTP         *http.Client
	signer       *v4.Signer
}

func New(ak, sk, region string) *Client {
	return &Client{
		AccessKey: ak,
		SecretKey: sk,
		Region:    region,
		HTTP:      &http.Client{Timeout: 30 * time.Second},
		signer:    v4.NewSigner(),
	}
}

// WithRegion 复制出一个指向其他区域的客户端，凭证、HTTP 客户端和签名器共用，
// 用于同一套凭证要跨区域调用（如 profile 在别的区域）的场景。
func (c *Client) WithRegion(region string) *Client {
	cp := *c
	cp.Region = region
	return &cp
}

func NewWithProxy(ak, sk, region string, proxy *config.Proxy) *Client {
	c := New(ak, sk, region)
	if proxy != nil && proxy.IsSet() {
		p := proxy.WithSession()
		c.HTTP = config.HTTPClient(p)
	}
	return c
}

func (c *Client) creds() aws.Credentials {
	return aws.Credentials{
		AccessKeyID:     c.AccessKey,
		SecretAccessKey: c.SecretKey,
		SessionToken:    c.SessionToken,
	}
}

var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
}

func (c *Client) post(signService, target, endpoint, contentType string, body []byte) ([]byte, int, error) {
	if contentType == "" {
		contentType = "application/x-amz-json-1.0"
	}

	req, err := http.NewRequest("POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", userAgents[time.Now().UnixNano()%int64(len(userAgents))])
	if target != "" {
		req.Header.Set("X-Amz-Target", target)
	}

	h := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(h[:])

	if err := c.signer.SignHTTP(context.Background(), c.creds(), req, payloadHash, signService, c.Region, time.Now()); err != nil {
		return nil, 0, fmt.Errorf("签名失败: %v", err)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("读取响应失败: %w", err)
	}
	return data, resp.StatusCode, nil
}

func (c *Client) postJSON(signService, target, endpoint, ct string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSONRetry(signService, target, endpoint, ct, body, 3)
}

func retrySafeAWSTarget(target string) bool {
	op := target
	if dot := strings.LastIndex(op, "."); dot >= 0 {
		op = op[dot+1:]
	}
	for _, prefix := range []string{"Get", "List", "Describe", "Search", "Check", "Verify"} {
		if strings.HasPrefix(op, prefix) {
			return true
		}
	}
	return false
}

func (c *Client) postJSONRetry(signService, target, endpoint, ct string, body interface{}, maxRetries int) (map[string]interface{}, int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, 0, fmt.Errorf("序列化请求失败: %w", err)
	}
	networkRetrySafe := retrySafeAWSTarget(target)
	for i := 0; i <= maxRetries; i++ {
		data, code, err := c.post(signService, target, endpoint, ct, b)
		if err != nil {
			// A write/create request may have reached AWS even when the response was
			// lost locally. Retrying that ambiguous failure can create duplicate
			// users/groups/resources, so only read-only operations retry network errors.
			if networkRetrySafe && i < maxRetries {
				time.Sleep(time.Duration(3+i*2) * time.Second)
				continue
			}
			return nil, 0, err
		}
		if code == http.StatusTooManyRequests && i < maxRetries {
			// A concrete 429 response means the service rejected the attempt.
			time.Sleep(time.Duration(5+i*10) * time.Second)
			continue
		}
		if len(strings.TrimSpace(string(data))) == 0 {
			return map[string]interface{}{}, code, nil
		}
		var m map[string]interface{}
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, code, fmt.Errorf("解析远端 JSON 失败: %w（响应: %s）", err, logsafe.RemoteBody(data))
		}
		return m, code, nil
	}
	return nil, 0, fmt.Errorf("重试 %d 次仍失败", maxRetries)
}

// ── 各服务便捷方法 ───────────────────────────────────────────────

func (c *Client) SWB(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("sso", target,
		fmt.Sprintf("https://sso.%s.amazonaws.com/control/", c.Region),
		"application/x-amz-json-1.1", body)
}

func (c *Client) SSOAdmin(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("sso", target,
		fmt.Sprintf("https://sso.%s.amazonaws.com/", c.Region),
		"application/x-amz-json-1.1", body)
}

func (c *Client) IDStore(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSONRetry("identitystore", target,
		fmt.Sprintf("https://identitystore.%s.amazonaws.com/identitystore/", c.Region),
		"", body, 1)
}

func (c *Client) idStorePub(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("identitystore", target,
		fmt.Sprintf("https://identitystore.%s.amazonaws.com/", c.Region),
		"application/x-amz-json-1.1", body)
}

func (c *Client) CW(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("codewhisperer", target,
		fmt.Sprintf("https://codewhisperer.%s.amazonaws.com/", c.Region),
		"", body)
}

func (c *Client) QDev(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("q", target,
		fmt.Sprintf("https://codewhisperer.%s.amazonaws.com/", c.Region),
		"", body)
}

func (c *Client) UserSub(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("user-subscriptions", target,
		fmt.Sprintf("https://service.user-subscriptions.%s.amazonaws.com/", c.Region),
		"", body)
}

func (c *Client) Org(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("organizations", target,
		fmt.Sprintf("https://organizations.%s.amazonaws.com/", c.Region),
		"application/x-amz-json-1.1", body)
}

// ── STS ──────────────────────────────────────────────────────────

func (c *Client) GetCallerIdentity() (arn, account string, err error) {
	form := []byte("Action=GetCallerIdentity&Version=2011-06-15")
	req, err := http.NewRequest("POST",
		fmt.Sprintf("https://sts.%s.amazonaws.com/", c.Region),
		bytes.NewReader(form))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	h := sha256.Sum256(form)
	if err := c.signer.SignHTTP(context.Background(), c.creds(), req, hex.EncodeToString(h[:]), "sts", c.Region, time.Now()); err != nil {
		return "", "", fmt.Errorf("STS 签名失败: %w", err)
	}

	resp, e := c.HTTP.Do(req)
	if e != nil {
		return "", "", e
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if readErr != nil {
		return "", "", fmt.Errorf("读取 STS 响应失败: %w", readErr)
	}

	var r struct {
		Arn     string `xml:"GetCallerIdentityResult>Arn"`
		Account string `xml:"GetCallerIdentityResult>Account"`
	}
	if err := xml.Unmarshal(data, &r); err != nil {
		return "", "", fmt.Errorf("解析 STS 身份响应失败: %w", err)
	}
	if r.Arn == "" {
		return "", "", fmt.Errorf("身份验证失败: %s", string(data[:min(200, len(data))]))
	}
	return r.Arn, r.Account, nil
}

func (c *Client) GetSessionToken() (*Client, error) {
	form := []byte("Action=GetSessionToken&DurationSeconds=3600&Version=2011-06-15")
	req, err := http.NewRequest("POST",
		fmt.Sprintf("https://sts.%s.amazonaws.com/", c.Region),
		bytes.NewReader(form))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	h := sha256.Sum256(form)
	if err := c.signer.SignHTTP(context.Background(), c.creds(), req, hex.EncodeToString(h[:]), "sts", c.Region, time.Now()); err != nil {
		return nil, fmt.Errorf("STS 签名失败: %w", err)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if readErr != nil {
		return nil, fmt.Errorf("读取 STS 临时凭证响应失败: %w", readErr)
	}

	var cr struct {
		AK    string `xml:"GetSessionTokenResult>Credentials>AccessKeyId"`
		SK    string `xml:"GetSessionTokenResult>Credentials>SecretAccessKey"`
		Token string `xml:"GetSessionTokenResult>Credentials>SessionToken"`
	}
	if err := xml.Unmarshal(data, &cr); err != nil {
		return nil, fmt.Errorf("解析 STS 临时凭证响应失败: %w", err)
	}
	if cr.AK == "" {
		return nil, fmt.Errorf("获取临时凭证失败: %s", string(data[:min(300, len(data))]))
	}

	return &Client{
		AccessKey:    cr.AK,
		SecretKey:    cr.SK,
		SessionToken: cr.Token,
		Region:       c.Region,
		HTTP:         c.HTTP,
		signer:       v4.NewSigner(),
	}, nil
}

// ── Kiro Management (SigV4, service=codewhisperer) ──────────────

func (c *Client) KiroMgmt(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("codewhisperer", target,
		fmt.Sprintf("https://management.%s.kiro.dev/", c.Region),
		"application/x-amz-json-1.0", body)
}

func (c *Client) KiroMgmtQ(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("q", target,
		fmt.Sprintf("https://management.%s.kiro.dev/", c.Region),
		"application/x-amz-json-1.0", body)
}

// ── Service Quotas ──────────────────────────────────────────────

type M = map[string]interface{}

type KiroQuotaResult struct {
	QuotaName     string  `json:"quota_name"`
	AppliedValue  float64 `json:"applied_value"`
	DefaultValue  float64 `json:"default_value"`
	HasKiroAccess bool    `json:"has_kiro_access"`
}

func (c *Client) serviceQuotas(target string, body interface{}) (map[string]interface{}, int, error) {
	return c.postJSON("servicequotas", target,
		fmt.Sprintf("https://servicequotas.%s.amazonaws.com/", c.Region),
		"application/x-amz-json-1.1", body)
}

func (c *Client) GetKiroQuota() ([]KiroQuotaResult, error) {
	r, code, err := c.serviceQuotas("ServiceQuotasV20190624.ListServiceQuotas", M{
		"ServiceCode": "kiro",
	})
	if err != nil {
		return nil, fmt.Errorf("请求失败: %v", err)
	}
	if code != 200 {
		msg := ""
		if r != nil {
			msg = Str(r, "message")
			if msg == "" {
				msg = Str(r, "Message")
			}
		}
		return nil, fmt.Errorf("[%d] %s", code, msg)
	}

	quotas := Arr(r, "Quotas")
	if len(quotas) == 0 {
		return nil, fmt.Errorf("未找到 Kiro 配额信息")
	}

	var results []KiroQuotaResult
	for _, q := range quotas {
		qm, ok := q.(map[string]interface{})
		if !ok {
			continue
		}
		name := Str(qm, "QuotaName")
		quotaCode := Str(qm, "QuotaCode")
		applied := 0.0
		if v, ok := qm["Value"].(float64); ok {
			applied = v
		}

		defaultVal := 0.0
		if quotaCode != "" {
			dr, dc, de := c.serviceQuotas("ServiceQuotasV20190624.GetAWSDefaultServiceQuota", M{
				"ServiceCode": "kiro",
				"QuotaCode":   quotaCode,
			})
			if de == nil && dc == 200 && dr != nil {
				if dq := Map(dr, "Quota"); dq != nil {
					if v, ok := dq["Value"].(float64); ok {
						defaultVal = v
					}
				}
			}
		}

		hasAccess := applied == 100 && defaultVal == 0
		results = append(results, KiroQuotaResult{
			QuotaName:     name,
			AppliedValue:  applied,
			DefaultValue:  defaultVal,
			HasKiroAccess: hasAccess,
		})
	}
	return results, nil
}

// ── JSON 辅助 ────────────────────────────────────────────────────

func Str(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func Map(m map[string]interface{}, key string) map[string]interface{} {
	if v, ok := m[key].(map[string]interface{}); ok {
		return v
	}
	return nil
}

func Arr(m map[string]interface{}, key string) []interface{} {
	if v, ok := m[key].([]interface{}); ok {
		return v
	}
	return nil
}
