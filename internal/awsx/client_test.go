package awsx

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSigV4SignaturePresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256") {
			t.Errorf("Authorization 头不是 SigV4 格式: %s", auth)
		}
		if !strings.Contains(auth, "Credential=AKIATEST") {
			t.Errorf("Credential 缺少 AccessKey: %s", auth)
		}
		if !strings.Contains(auth, "SignedHeaders=") {
			t.Errorf("缺少 SignedHeaders: %s", auth)
		}
		if !strings.Contains(auth, "Signature=") {
			t.Errorf("缺少 Signature: %s", auth)
		}

		amzDate := r.Header.Get("X-Amz-Date")
		if amzDate == "" {
			t.Error("缺少 X-Amz-Date 头")
		}

		w.WriteHeader(200)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := New("AKIATEST123456", "SecretKey123456", "us-east-1")
	data, code, err := c.post("testservice", "TestService.TestOp", srv.URL, "application/x-amz-json-1.0", []byte(`{}`))
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	if code != 200 {
		t.Fatalf("期望 200，得到 %d", code)
	}
	var resp map[string]interface{}
	json.Unmarshal(data, &resp)
	if resp["ok"] != true {
		t.Errorf("响应不匹配: %v", resp)
	}
}

func TestSigV4SessionToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("X-Amz-Security-Token")
		if token != "test-session-token" {
			t.Errorf("SessionToken 不匹配: got %q, want %q", token, "test-session-token")
		}
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "x-amz-security-token") {
			t.Errorf("SignedHeaders 应包含 x-amz-security-token: %s", auth)
		}
		w.WriteHeader(200)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := New("AKIATEST", "SECRET", "us-east-1")
	c.SessionToken = "test-session-token"
	_, code, err := c.post("svc", "Svc.Op", srv.URL, "", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if code != 200 {
		t.Fatalf("期望 200，得到 %d", code)
	}
}

func TestSigV4DifferentSignService(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "/q/") {
			t.Errorf("签名 service 应为 'q'，实际: %s", auth)
		}
		w.WriteHeader(200)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := New("AKIATEST", "SECRET", "us-east-1")
	c.postJSON("q", "AmazonQDeveloperService.CreateAssignment", srv.URL, "", M{"test": true})
}

// ── API 调用格式对齐 Python ─────────────────────────────────────

func TestSWBCallFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/x-amz-json-1.1" {
			t.Errorf("SWB Content-Type 应为 1.1: %s", r.Header.Get("Content-Type"))
		}
		target := r.Header.Get("X-Amz-Target")
		if target != "SWBService.UpdateSsoConfiguration" {
			t.Errorf("Target 不匹配: %s", target)
		}
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "/sso/") {
			t.Errorf("签名 service 应为 'sso': %s", auth)
		}
		body, _ := io.ReadAll(r.Body)
		var m map[string]interface{}
		json.Unmarshal(body, &m)
		if m["instanceArn"] != "arn:test" {
			t.Errorf("body 不匹配: %s", string(body))
		}
		w.WriteHeader(200)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := New("AKIATEST", "SECRET", "us-east-1")
	c.postJSON("sso", "SWBService.UpdateSsoConfiguration", srv.URL+"/control/",
		"application/x-amz-json-1.1", M{"instanceArn": "arn:test"})
}

func TestIdentityStoreCallFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/x-amz-json-1.0" {
			t.Errorf("IdentityStore Content-Type 应为 1.0: %s", r.Header.Get("Content-Type"))
		}
		target := r.Header.Get("X-Amz-Target")
		if target != "AWSIdentityStoreService.CreateUser" {
			t.Errorf("Target 不匹配: %s", target)
		}
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "/identitystore/") {
			t.Errorf("签名 service 应为 'identitystore': %s", auth)
		}
		body, _ := io.ReadAll(r.Body)
		var m map[string]interface{}
		json.Unmarshal(body, &m)
		if m["IdentityStoreId"] != "d-test" {
			t.Errorf("IdentityStoreId 不匹配: %s", string(body))
		}
		if m["PasswordMode"] != "OTP" {
			t.Errorf("PasswordMode 应为 OTP: %s", string(body))
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"Password":"tempPass123","User":{"UserId":"uid-123"}}`))
	}))
	defer srv.Close()

	c := New("AKIATEST", "SECRET", "us-east-1")
	c.postJSON("identitystore", "AWSIdentityStoreService.CreateUser",
		srv.URL+"/identitystore/", "",
		M{"IdentityStoreId": "d-test", "UserName": "testuser", "PasswordMode": "OTP", "Active": true})
}

func TestQDeveloperCallFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		if target != "AmazonQDeveloperService.CreateAssignment" {
			t.Errorf("Target 不匹配: %s", target)
		}
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "/q/") {
			t.Errorf("签名 service 应为 'q' (与 Python sign_service='q' 对齐): %s", auth)
		}
		body, _ := io.ReadAll(r.Body)
		var m map[string]interface{}
		json.Unmarshal(body, &m)
		if m["principalType"] != "USER" {
			t.Errorf("principalType 应为 USER: %s", string(body))
		}
		if m["subscriptionType"] != "Q_DEVELOPER_STANDALONE_POWER" {
			t.Errorf("subscriptionType 不匹配: %s", string(body))
		}
		w.WriteHeader(200)
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	c := New("AKIATEST", "SECRET", "us-east-1")
	c.postJSON("q", "AmazonQDeveloperService.CreateAssignment", srv.URL, "",
		M{"principalId": "uid-123", "principalType": "USER", "subscriptionType": "Q_DEVELOPER_STANDALONE_POWER"})
}

func TestUserSubscriptionsCallFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		if target != "AWSZornControlPlaneService.ListUserSubscriptions" {
			t.Errorf("Target 不匹配: %s", target)
		}
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "/user-subscriptions/") {
			t.Errorf("签名 service 应为 'user-subscriptions': %s", auth)
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"subscriptions":[{"principal":{"user":"uid-123"},"status":"PENDING"}]}`))
	}))
	defer srv.Close()

	c := New("AKIATEST", "SECRET", "us-east-1")
	c.postJSON("user-subscriptions", "AWSZornControlPlaneService.ListUserSubscriptions",
		srv.URL, "", M{"instanceArn": "arn:test", "maxResults": 1000, "subscriptionRegion": "us-east-1"})
}

func TestCodeWhispererCallFormat(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		if target != "AWSCodeWhispererService.ListProfiles" {
			t.Errorf("Target 不匹配: %s", target)
		}
		auth := r.Header.Get("Authorization")
		if !strings.Contains(auth, "/codewhisperer/") {
			t.Errorf("签名 service 应为 'codewhisperer': %s", auth)
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"profiles":[]}`))
	}))
	defer srv.Close()

	c := New("AKIATEST", "SECRET", "us-east-1")
	c.postJSON("codewhisperer", "AWSCodeWhispererService.ListProfiles", srv.URL, "",
		M{"optInFeaturesType": "KIRO"})
}

// ── 业务逻辑测试 ────────────────────────────────────────────────

func TestJSONHelpers(t *testing.T) {
	m := map[string]interface{}{
		"str": "hello",
		"num": 42.0,
		"obj": map[string]interface{}{"nested": "val"},
		"arr": []interface{}{"a", "b"},
	}

	if Str(m, "str") != "hello" {
		t.Error("jStr 失败")
	}
	if Str(m, "missing") != "" {
		t.Error("jStr 缺失值应返回空")
	}
	if Map(m, "obj") == nil || Str(Map(m, "obj"), "nested") != "val" {
		t.Error("jMap 失败")
	}
	if len(Arr(m, "arr")) != 2 {
		t.Error("jArr 失败")
	}
}

func TestPostRetry429(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 2 {
			w.WriteHeader(429)
			w.Write([]byte(`{"message":"Rate exceeded"}`))
			return
		}
		w.WriteHeader(200)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := New("AKIATEST", "SECRET", "us-east-1")
	_, code, err := c.postJSONRetry("svc", "Svc.Op", srv.URL, "", M{}, 3)
	if err != nil {
		t.Fatalf("重试后应成功: %v", err)
	}
	if code != 200 {
		t.Fatalf("期望 200，得到 %d", code)
	}
	if attempts != 3 {
		t.Errorf("期望 3 次尝试，实际 %d 次", attempts)
	}
}

// ── Store 测试 ──────────────────────────────────────────────────

func TestRetrySafeAWSTargetOnlyRetriesReadLikeOperations(t *testing.T) {
	readTargets := []string{
		"IdentityStore.GetUserId",
		"IdentityStore.ListUsers",
		"Service.DescribeAccount",
		"Service.SearchResources",
		"Service.CheckStatus",
		"Service.VerifyToken",
	}
	for _, target := range readTargets {
		if !retrySafeAWSTarget(target) {
			t.Fatalf("读取类操作应允许网络错误重试: %s", target)
		}
	}

	writeTargets := []string{
		"IdentityStore.CreateUser",
		"IdentityStore.UpdateUser",
		"IdentityStore.DeleteUser",
		"Service.PutResource",
		"Service.RegisterAccount",
		"Service.CompleteSignup",
		"",
	}
	for _, target := range writeTargets {
		if retrySafeAWSTarget(target) {
			t.Fatalf("写入类或未知操作不得在不确定网络错误后自动重放: %q", target)
		}
	}
}

func TestWriteOperationNetworkErrorIsNotReplayed(t *testing.T) {
	calls := 0
	c := New("AKIATEST", "SECRET", "us-east-1")
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("connection reset after request may have been sent")
	})}
	_, _, err := c.postJSONRetry("identitystore", "IdentityStore.CreateUser", "https://example.com", "", M{}, 3)
	if err == nil {
		t.Fatal("不确定网络错误必须返回给调用方")
	}
	if calls != 1 {
		t.Fatalf("创建类操作不得自动重放，实际请求次数=%d", calls)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
