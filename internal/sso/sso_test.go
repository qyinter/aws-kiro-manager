package sso

import (
	"io"
	"kiro-manager/internal/awsx"
	"net/http"
	"strings"
	"testing"
)

func TestSSOPostJSONKeepsConfiguredTransport(t *testing.T) {
	called := false
	session := newSSOSession()
	session.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		called = true
		if r.Method != http.MethodPost {
			t.Fatalf("SSO JSON 请求方法错误: %s", r.Method)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			Request:    r,
		}, nil
	})
	code, body, err := session.postJSON("https://example.com/login", awsx.M{"x": 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !called || code != http.StatusOK || body["ok"] != true {
		t.Fatalf("SSO 请求未使用会话 Transport: called=%v code=%d body=%v", called, code, body)
	}
}

func TestCaptchaImageURLRequiresPublicHTTPSShape(t *testing.T) {
	valid := []string{
		"https://cdn.example.com/captcha.png",
		"https://example.com/path?q=1",
	}
	for _, raw := range valid {
		if !validCaptchaImageURL(raw) {
			t.Fatalf("合法 HTTPS 图片地址被拒绝: %s", raw)
		}
	}
	invalid := []string{
		"http://cdn.example.com/captcha.png",
		"https://user:pass@example.com/captcha.png",
		"javascript:alert(1)",
		"/relative/path",
		"",
	}
	for _, raw := range invalid {
		if validCaptchaImageURL(raw) {
			t.Fatalf("不安全图片地址被接受: %q", raw)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
