// Package logsafe 负责把远端响应、密钥等敏感内容渲染成可以安全写进日志和
// 错误信息的形式：该脱敏的脱敏，该只留指纹的只留指纹。
package logsafe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// 远端响应里混着 token、密码、验证码等敏感字段，日志和错误信息统一先脱敏
// 再输出，避免把凭证写进系统日志或推给前端。

func sensitiveField(key string) bool {
	normalized := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(key))
	switch normalized {
	case "token", "accesstoken", "refreshtoken", "idtoken", "csrftoken", "csrf",
		"redemptiontoken", "captchatoken", "authorization", "cookie",
		"password", "passwordstring", "newpassword", "secret", "secretkey", "apikey", "rawkey",
		"workflowstatehandle", "workflowresulthandle", "credential",
		"seed", "totpregistrationrequestseed", "otp", "totp", "codeverifier",
		"accesscode", "amcsaccesscode", "authcode", "authorizationcode", "sessionid", "challengemetadata":
		return true
	default:
		return false
	}
}

func redactValue(v interface{}) interface{} {
	switch value := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(value))
		for key, item := range value {
			if sensitiveField(key) {
				out[key] = "[REDACTED]"
			} else {
				out[key] = redactValue(item)
			}
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(value))
		for i, item := range value {
			out[i] = redactValue(item)
		}
		return out
	default:
		return value
	}
}

func RemoteSummary(v interface{}) string {
	b, err := json.Marshal(redactValue(v))
	if err != nil {
		return "远端返回了无法序列化的错误详情"
	}
	if len(b) > 500 {
		b = b[:500]
	}
	return string(b)
}

func RemoteBody(data []byte) string {
	var decoded interface{}
	if json.Unmarshal(data, &decoded) == nil {
		return RemoteSummary(decoded)
	}
	text := strings.ToValidUTF8(string(data), "�")
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r >= 0x20 {
			return r
		}
		return -1
	}, text)
	if len(text) > 500 {
		text = text[:500]
	}
	if strings.TrimSpace(text) == "" {
		return fmt.Sprintf("远端错误响应（%d 字节）", len(data))
	}
	return text
}

func KeyFingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:6])
}
