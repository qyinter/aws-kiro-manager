// Package sso 负责 AWS SSO 登录链路：PKCE、TOTP、验证码识别，
// 以及在此之上创建和吊销用户 API Key。
package sso

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"kiro-manager/internal/awsx"
	"kiro-manager/internal/config"
	"kiro-manager/internal/httpx"
	"kiro-manager/internal/idgen"
	"kiro-manager/internal/logsafe"
	"math/big"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
)

const (
	kiroPortalBase  = "https://app.kiro.dev"
	kiroRedirectURI = "https://app.kiro.dev/signin/oauth"
)

var kiroMgmtRegionList = []string{"us-east-1", "eu-central-1"}

// ── PKCE ─────────────────────────────────────────────────────────

func pkceVerifier() string {
	b := make([]byte, 64)
	crand.Read(b)
	return fmt.Sprintf("%x", b)
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// ── Fingerprint / VisitorID ──────────────────────────────────────

func ssoFingerprint() string {
	b := make([]byte, 512)
	crand.Read(b)
	return "ECdITeCs:" + strings.TrimRight(base64.StdEncoding.EncodeToString(b), "=")
}

func kiroVisitorID() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	var sb strings.Builder
	for i := 0; i < 11; i++ {
		sb.WriteByte(chars[rand.Intn(len(chars))])
	}
	return fmt.Sprintf("%d-%s", time.Now().UnixMilli(), sb.String())
}

func ssoVisitorID() string {
	h4 := func() string {
		b := make([]byte, 2)
		crand.Read(b)
		return fmt.Sprintf("%04x", b)
	}
	p3 := h4()
	return fmt.Sprintf("%s%s-%s-7%s-%s-%s%s%s", h4(), h4(), h4(), p3[1:], h4(), h4(), h4(), h4())
}

// ── TOTP (MFA 可能不触发，但保留 fallback) ───────────────────────

func computeTOTP(seedBase32 string) string {
	seed := strings.ToUpper(seedBase32)
	for len(seed)%8 != 0 {
		seed += "="
	}
	keyBytes, err := base32.StdEncoding.DecodeString(seed)
	if err != nil {
		keyBytes = []byte(seedBase32)
	}

	counter := uint64(time.Now().Unix() / 30)
	cb := make([]byte, 8)
	binary.BigEndian.PutUint64(cb, counter)

	var hmacFn func() hash.Hash = sha1.New
	mac := hmacSig(hmacFn, keyBytes, cb)
	offset := mac[len(mac)-1] & 0x0F
	code := binary.BigEndian.Uint32(mac[offset:offset+4]) & 0x7FFFFFFF
	return fmt.Sprintf("%06d", code%1000000)
}

func hmacSig(hashFn func() hash.Hash, key, data []byte) []byte {
	blockSize := 64
	if len(key) > blockSize {
		h := hashFn()
		h.Write(key)
		key = h.Sum(nil)
	}
	if len(key) < blockSize {
		key = append(key, make([]byte, blockSize-len(key))...)
	}
	ipad := make([]byte, blockSize)
	opad := make([]byte, blockSize)
	for i := range ipad {
		ipad[i] = key[i] ^ 0x36
		opad[i] = key[i] ^ 0x5c
	}
	inner := hashFn()
	inner.Write(ipad)
	inner.Write(data)
	outer := hashFn()
	outer.Write(opad)
	outer.Write(inner.Sum(nil))
	return outer.Sum(nil)
}

// ── JWE Encryption (RSA-OAEP-256 + A256GCM) ─────────────────────

func encryptPasswordJWE(password string, pubKeyJWK map[string]interface{},
	issuer, audience, region string) (string, error) {

	b64url := func(data []byte) string {
		return base64.RawURLEncoding.EncodeToString(data)
	}

	kid := awsx.Str(pubKeyJWK, "kid")
	headerJSON, _ := json.Marshal(map[string]string{
		"alg": "RSA-OAEP-256", "kid": kid, "enc": "A256GCM",
		"cty": "enc", "typ": "application/aws+signin+jwe",
	})
	headerB64 := b64url(headerJSON)

	now := time.Now().Unix()
	claimsJSON, _ := json.Marshal(map[string]interface{}{
		"iss": fmt.Sprintf("%s.%s", region, issuer),
		"iat": now, "nbf": now, "jti": idgen.UUID(), "exp": now + 300,
		"aud": fmt.Sprintf("%s.%s", region, audience), "password": password,
	})

	cek := make([]byte, 32)
	crand.Read(cek)

	nBytes, _ := base64.RawURLEncoding.DecodeString(awsx.Str(pubKeyJWK, "n"))
	eBytes, _ := base64.RawURLEncoding.DecodeString(awsx.Str(pubKeyJWK, "e"))
	nInt := new(big.Int).SetBytes(nBytes)
	eInt := new(big.Int).SetBytes(eBytes)
	pubKey := &rsa.PublicKey{N: nInt, E: int(eInt.Int64())}

	encCEK, err := rsa.EncryptOAEP(sha256.New(), crand.Reader, pubKey, cek, nil)
	if err != nil {
		return "", fmt.Errorf("RSA-OAEP: %v", err)
	}

	iv := make([]byte, 12)
	crand.Read(iv)
	block, _ := aes.NewCipher(cek)
	aesgcm, _ := cipher.NewGCM(block)
	sealed := aesgcm.Seal(nil, iv, claimsJSON, []byte(headerB64))
	ct := sealed[:len(sealed)-16]
	tag := sealed[len(sealed)-16:]

	return fmt.Sprintf("%s.%s.%s.%s.%s", headerB64, b64url(encCEK), b64url(iv), b64url(ct), b64url(tag)), nil
}

// ── HTTP Session ─────────────────────────────────────────────────

type SSOSession struct {
	client *http.Client
	jar    *cookiejar.Jar
}

func newSSOSession() *SSOSession {
	return newSSOSessionWithProxy(nil)
}

func newSSOSessionWithProxy(proxy *config.Proxy) *SSOSession {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 30 * time.Second, Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	if proxy != nil && proxy.IsSet() {
		client.Transport = proxy.Transport()
	}
	return &SSOSession{client: client, jar: jar}
}

func (s *SSOSession) doGet(u string) error {
	resp, err := s.client.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("GET %s 返回 %d", resp.Request.URL.Hostname(), resp.StatusCode)
	}
	return nil
}

func (s *SSOSession) getLocation(u string) (int, string, error) {
	resp, err := s.client.Get(u)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	return resp.StatusCode, resp.Header.Get("Location"), nil
}

func (s *SSOSession) postJSON(u string, body interface{}, hdrs map[string]string) (int, map[string]interface{}, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, nil, fmt.Errorf("序列化 SSO 请求失败: %w", err)
	}
	req, err := http.NewRequest("POST", u, bytes.NewReader(b))
	if err != nil {
		return 0, nil, fmt.Errorf("创建 SSO 请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	// Keep the session's transport so proxy configuration is not lost during
	// the JSON stages of sign-in. Redirects are intentionally enabled here.
	followClient := &http.Client{Timeout: 30 * time.Second, Jar: s.jar, Transport: s.client.Transport}
	resp, err := followClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("读取 SSO 响应失败: %w", err)
	}
	if len(data) > 1<<20 {
		return resp.StatusCode, nil, fmt.Errorf("SSO 响应超过 1 MiB 限制")
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return resp.StatusCode, map[string]interface{}{}, nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		return resp.StatusCode, nil, fmt.Errorf("解析 SSO JSON 失败: %w（响应: %s）", err, logsafe.RemoteBody(data))
	}
	return resp.StatusCode, m, nil
}

func (s *SSOSession) setCookie(domain, name, value string) {
	u, _ := url.Parse("https://" + domain)
	s.jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
}

// ── CBOR + Management API ────────────────────────────────────────

func cborPostWithClient(op string, body map[string]interface{}, visitorID string, client *http.Client) (map[string]interface{}, error) {
	u := fmt.Sprintf("%s/service/KiroWebPortalService/operation/%s", kiroPortalBase, op)
	data, err := cbor.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", u, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("创建 %s 请求失败: %w", op, err)
	}
	req.Header.Set("Content-Type", "application/cbor")
	req.Header.Set("Accept", "application/cbor")
	req.Header.Set("smithy-protocol", "rpc-v2-cbor")
	req.Header.Set("x-amz-user-agent", "aws-sdk-js/1.0.0 ua/2.1 os/macOS lang/js md/browser m/N,awsx.M,E")
	req.Header.Set("amz-sdk-request", "attempt=1; max=1")
	req.Header.Set("amz-sdk-invocation-id", idgen.UUID())
	req.Header.Set("x-kiro-visitorid", visitorID)
	req.Header.Set("Origin", kiroPortalBase)
	req.Header.Set("Referer", kiroPortalBase+"/")
	req.Header.Set("Cookie", "kiro-visitor-id="+visitorID)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rd, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("读取 %s 响应失败: %w", op, err)
	}
	if len(rd) > 1<<20 {
		return nil, fmt.Errorf("%s 响应超过 1 MiB 限制", op)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s 失败 (%d): %s", op, resp.StatusCode, logsafe.RemoteBody(rd))
	}
	if len(rd) == 0 {
		return map[string]interface{}{}, nil
	}
	var result map[string]interface{}
	if err := cbor.Unmarshal(rd, &result); err != nil {
		return nil, fmt.Errorf("解析 %s CBOR 响应失败: %w", op, err)
	}
	return result, nil
}

func cborPost(op string, body map[string]interface{}, visitorID string) (map[string]interface{}, error) {
	return cborPostWithClient(op, body, visitorID, &http.Client{Timeout: 30 * time.Second})
}

func mgmtCallWithClient(target string, body map[string]interface{}, accessToken, csrfToken, visitorID, region string, client *http.Client) (map[string]interface{}, error) {
	u := fmt.Sprintf("https://management.%s.kiro.dev", region)
	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("序列化 %s 请求失败: %w", target, err)
	}
	req, err := http.NewRequest("POST", u, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("创建 %s 请求失败: %w", target, err)
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.0")
	req.Header.Set("x-amz-target", "KiroControlPlaneBearerService."+target)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("x-csrf-token", csrfToken)
	req.Header.Set("x-kiro-visitorid", visitorID)
	req.Header.Set("amz-sdk-request", "attempt=1; max=1")
	req.Header.Set("amz-sdk-invocation-id", idgen.UUID())
	req.Header.Set("Origin", kiroPortalBase)
	req.Header.Set("Referer", kiroPortalBase+"/")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rd, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("读取 %s 响应失败: %w", target, err)
	}
	if len(rd) > 1<<20 {
		return nil, fmt.Errorf("%s 响应超过 1 MiB 限制", target)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("%s (%d): %s", target, resp.StatusCode, logsafe.RemoteBody(rd))
	}
	if len(strings.TrimSpace(string(rd))) == 0 {
		return map[string]interface{}{}, nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal(rd, &m); err != nil {
		return nil, fmt.Errorf("解析 %s JSON 响应失败: %w（响应: %s）", target, err, logsafe.RemoteBody(rd))
	}
	return m, nil
}

func mgmtCall(target string, body map[string]interface{}, accessToken, csrfToken, visitorID, region string) (map[string]interface{}, error) {
	return mgmtCallWithClient(target, body, accessToken, csrfToken, visitorID, region, &http.Client{Timeout: 30 * time.Second})
}

// ── CAPTCHA (YesCaptcha) ─────────────────────────────────────────

const threatMitigationAPI = "us-east-1.threat-mitigation.aws.amazon.com"

func captchaPost(endpoint string, body awsx.M, proxy *config.Proxy) (awsx.M, error) {
	u := fmt.Sprintf("https://%s%s", threatMitigationAPI, endpoint)
	b, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("序列化 CAPTCHA 请求失败: %w", err)
	}
	req, err := http.NewRequest("POST", u, bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("创建 CAPTCHA 请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://cdn.us-east-1.threat-mitigation.aws.amazon.com")
	// 走与登录同一出口 IP：proxy 已在上游 WithSession，直接复用其 Transport。
	client := &http.Client{Timeout: 30 * time.Second}
	if proxy != nil && proxy.IsSet() {
		client.Transport = proxy.Transport()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	rd, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return nil, fmt.Errorf("读取 CAPTCHA 响应失败: %w", err)
	}
	if len(rd) > 1<<20 {
		return nil, fmt.Errorf("CAPTCHA 响应超过 1 MiB 限制")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("CAPTCHA 服务返回 %d: %s", resp.StatusCode, logsafe.RemoteBody(rd))
	}
	var m awsx.M
	if err := json.Unmarshal(rd, &m); err != nil {
		return nil, fmt.Errorf("解析 CAPTCHA 响应失败: %w", err)
	}
	return m, nil
}

func captchaImageClient(proxy *config.Proxy) *http.Client {
	// 默认用 SSRF 防护 Transport；配置了动态代理时改走代理出口
	// （出口即代理，触达不到内网，SSRF 风险由代理侧隔离）。
	transport := httpx.SafeTransport()
	if proxy != nil && proxy.IsSet() {
		transport = proxy.Transport()
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("CAPTCHA 图片重定向次数过多")
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("CAPTCHA 图片仅允许 HTTPS")
			}
			return nil
		},
	}
}

func validCaptchaImageURL(raw string) bool {
	u, err := url.ParseRequestURI(strings.TrimSpace(raw))
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

func solveCaptcha(captchaToken, yesCaptchaKey string, proxy *config.Proxy, lg func(string)) (string, error) {
	lg("  [CAPTCHA] 获取 challenge...")
	cr, err := captchaPost("/challenge", awsx.M{"redemptionToken": captchaToken}, proxy)
	if err != nil {
		return "", fmt.Errorf("challenge: %v", err)
	}
	challengeMeta := awsx.Str(cr, "challengeMetadata")
	redemptionToken := awsx.Str(cr, "redemptionToken")

	lg("  [CAPTCHA] 获取验证码图片...")
	ir, err := captchaPost("/amcs/image", awsx.M{"sessionId": challengeMeta}, proxy)
	if err != nil {
		return "", fmt.Errorf("image: %v", err)
	}
	imageURL := awsx.Str(ir, "imageCdnUrl")
	if !validCaptchaImageURL(imageURL) {
		return "", fmt.Errorf("CAPTCHA 返回了无效的图片地址")
	}
	imageClient := captchaImageClient(proxy)

	for attempt := 0; attempt < 5; attempt++ {
		lg(fmt.Sprintf("  [CAPTCHA] 下载+识别图片 (%d/5)...", attempt+1))
		imgResp, err := imageClient.Get(imageURL)
		if err != nil {
			continue
		}
		imgData, readErr := io.ReadAll(io.LimitReader(imgResp.Body, (5<<20)+1))
		imgResp.Body.Close()
		if readErr != nil || imgResp.StatusCode < 200 || imgResp.StatusCode >= 300 || len(imgData) == 0 || len(imgData) > 5<<20 {
			continue
		}
		imgB64 := base64.StdEncoding.EncodeToString(imgData)

		guess := recognizeYesCaptcha(imgB64, yesCaptchaKey, proxy)
		if guess == "" {
			lg("  [CAPTCHA] 识别失败，刷新...")
			if refreshed, refreshErr := captchaPost("/amcs/image", awsx.M{"sessionId": challengeMeta}, proxy); refreshErr == nil {
				candidate := awsx.Str(refreshed, "imageCdnUrl")
				if validCaptchaImageURL(candidate) {
					ir, imageURL = refreshed, candidate
				}
			}
			continue
		}
		lg(fmt.Sprintf("  [CAPTCHA] 识别结果: %s", guess))

		vr, err := captchaPost("/amcs/verify", awsx.M{"guess": guess, "sessionId": challengeMeta}, proxy)
		if err != nil || awsx.Str(vr, "amcsAccessCode") == "" {
			lg("  [CAPTCHA] 验证失败，刷新...")
			if refreshed, refreshErr := captchaPost("/amcs/image", awsx.M{"sessionId": challengeMeta}, proxy); refreshErr == nil {
				candidate := awsx.Str(refreshed, "imageCdnUrl")
				if validCaptchaImageURL(candidate) {
					ir, imageURL = refreshed, candidate
				}
			}
			continue
		}

		lg("  [CAPTCHA] 提交 accessCode...")
		sr, err := captchaPost("/submit", awsx.M{
			"redemptionToken":     redemptionToken,
			"challengeAccessCode": awsx.Str(vr, "amcsAccessCode"),
		}, proxy)
		if err != nil {
			return "", fmt.Errorf("submit: %v", err)
		}
		ac := awsx.Str(sr, "accessCode")
		if ac == "" {
			return "", fmt.Errorf("submit 无 accessCode: %s", logsafe.RemoteSummary(sr))
		}
		lg("  [CAPTCHA] 验证通过!")
		return ac, nil
	}
	return "", fmt.Errorf("CAPTCHA 识别失败: 达到最大重试次数")
}

func recognizeYesCaptcha(imgB64, clientKey string, proxy *config.Proxy) string {
	payload := awsx.M{
		"clientKey": clientKey,
		"task":      awsx.M{"type": "ImageToTextTaskM1", "body": imgB64},
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return ""
	}
	client := &http.Client{Timeout: 30 * time.Second}
	if proxy != nil && proxy.IsSet() {
		client.Transport = proxy.Transport()
	}
	resp, err := client.Post("https://api.yescaptcha.com/createTask", "application/json", bytes.NewReader(b))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	rd, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(rd) > 1<<20 || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	var cr awsx.M
	if err := json.Unmarshal(rd, &cr); err != nil {
		return ""
	}
	taskID := awsx.Str(cr, "taskId")
	if taskID == "" {
		return ""
	}

	for i := 0; i < 30; i++ {
		time.Sleep(1 * time.Second)
		payload2 := awsx.M{"clientKey": clientKey, "taskId": taskID}
		b2, err := json.Marshal(payload2)
		if err != nil {
			return ""
		}
		resp2, err := client.Post("https://api.yescaptcha.com/getTaskResult", "application/json", bytes.NewReader(b2))
		if err != nil {
			continue
		}
		rd2, readErr := io.ReadAll(io.LimitReader(resp2.Body, (1<<20)+1))
		resp2.Body.Close()
		if readErr != nil || len(rd2) > 1<<20 || resp2.StatusCode < 200 || resp2.StatusCode >= 300 {
			continue
		}
		var rr awsx.M
		if err := json.Unmarshal(rd2, &rr); err != nil {
			continue
		}
		if awsx.Str(rr, "status") == "ready" {
			if sol := awsx.Map(rr, "solution"); sol != nil {
				return awsx.Str(sol, "text")
			}
		}
	}
	return ""
}

// ── Dynamic Proxy ───────────────────────────────────────────────

// ── Signin State Machine ─────────────────────────────────────────

type SigninSM struct {
	dirID, region, signinBase  string
	session                    *SSOSession
	handle, initHandle, stepID string
	publicKey                  map[string]interface{}
	pubKeyMeta                 map[string]string
	visitorID                  string
	captchaToken               string
	yesCaptchaKey              string
	proxy                      *config.Proxy
	log                        func(string)
}

func newSigninSM(dirID, region, yesCaptchaKey string, proxy *config.Proxy, lg func(string)) *SigninSM {
	return &SigninSM{
		dirID: dirID, region: region, session: newSSOSessionWithProxy(proxy),
		signinBase: fmt.Sprintf("https://%s.signin.aws", region),
		visitorID:  ssoVisitorID(), pubKeyMeta: map[string]string{},
		yesCaptchaKey: yesCaptchaKey, proxy: proxy, log: lg,
	}
}

func (sm *SigninSM) cookies() {
	d := sm.region + ".signin.aws"
	if sm.stepID != "" {
		sm.session.setCookie(d, "workflow-step-id", sm.stepID)
	}
	if sm.handle != "" {
		sm.session.setCookie(d, "login-interview-token", sm.handle)
	}
}

func (sm *SigninSM) exec(stepID, handle string, inputs []awsx.M, actionID string, captchaReq ...awsx.M) (awsx.M, error) {
	u := fmt.Sprintf("%s/platform/%s/api/execute", sm.signinBase, sm.dirID)
	rid := idgen.UUID()
	body := awsx.M{"stepId": stepID, "workflowStateHandle": handle, "inputs": inputs,
		"visitorId": sm.visitorID, "requestId": rid}
	if actionID != "" {
		body["actionId"] = actionID
	}
	if len(captchaReq) > 0 && captchaReq[0] != nil {
		body["captchaRequest"] = captchaReq[0]
	}
	hdrs := map[string]string{
		"Origin":           sm.signinBase,
		"Referer":          fmt.Sprintf("%s/platform/%s/login?workflowStateHandle=%s", sm.signinBase, sm.dirID, sm.initHandle),
		"x-amzn-requestid": rid,
		"x-amz-date":       time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT"),
		"priority":         "u=1, i",
	}
	sm.cookies()
	code, resp, err := sm.session.postJSON(u, body, hdrs)
	if err != nil {
		return nil, err
	}
	if code >= 400 {
		return nil, fmt.Errorf("execute (%d): %s", code, logsafe.RemoteSummary(resp))
	}
	if h := awsx.Str(resp, "workflowStateHandle"); h != "" {
		sm.handle = h
	}
	if s := awsx.Str(resp, "stepId"); s != "" {
		sm.stepID = s
	}
	sm.cookies()
	return resp, nil
}

func (sm *SigninSM) loadLoginPage(u string) error {
	if err := sm.session.doGet(u); err != nil {
		return err
	}
	p, err := url.Parse(u)
	if err != nil {
		return fmt.Errorf("解析登录地址失败: %w", err)
	}
	sm.handle = p.Query().Get("workflowStateHandle")
	if sm.handle == "" {
		return fmt.Errorf("登录地址缺少 workflowStateHandle")
	}
	sm.initHandle = sm.handle
	d := sm.region + ".signin.aws"
	sm.session.setCookie(d, "platform-ubid", fmt.Sprintf("871-%07d-%07d", rand.Intn(1e7), rand.Intn(1e7)))
	sm.cookies()
	return nil
}

func (sm *SigninSM) init() error {
	if _, err := sm.exec("", sm.handle, []awsx.M{{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()}}, ""); err != nil {
		return err
	}
	_, err := sm.exec(sm.stepID, sm.handle, []awsx.M{{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()}}, "")
	return err
}

func (sm *SigninSM) submitUsername(username string) error {
	resp, err := sm.exec(sm.stepID, sm.handle, []awsx.M{
		{"input_type": "UserRequestInput", "username": username},
		{"input_type": "ApplicationTypeRequestInput", "applicationType": "SSO"},
		{"input_type": "UserEventRequestInput", "directoryId": sm.dirID, "userName": username,
			"userEvents": []awsx.M{{"input_type": "UserEvent", "eventType": "PAGE_SUBMIT", "pageName": "IDENTIFICATION", "timeSpentOnPage": 2000}}},
		{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()},
	}, "SUBMIT")
	if err != nil {
		return err
	}
	if wrd := awsx.Map(resp, "workflowResponseData"); wrd != nil {
		if enc := awsx.Map(wrd, "encryptionContextResponse"); enc != nil {
			sm.publicKey = enc
			sm.pubKeyMeta = map[string]string{
				"issuer":   or_(awsx.Str(enc, "issuer"), "signin"),
				"audience": or_(awsx.Str(enc, "audience"), "AWSPasswordService"),
				"region":   or_(awsx.Str(enc, "region"), sm.region),
			}
		}
	}
	if cr := awsx.Map(resp, "captchaResponse"); cr != nil {
		sm.captchaToken = awsx.Str(cr, "captchaToken")
		if sm.captchaToken != "" {
			sm.log("  检测到 CAPTCHA 要求")
		}
	}
	return nil
}

func or_(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (sm *SigninSM) submitPassword(username, password string) (awsx.M, error) {
	pubKey := awsx.Map(sm.publicKey, "publicKey")
	if pubKey == nil {
		pubKey = sm.publicKey
	}
	if pubKey == nil {
		return nil, fmt.Errorf("无加密公钥")
	}
	enc, err := encryptPasswordJWE(password, pubKey, sm.pubKeyMeta["issuer"], sm.pubKeyMeta["audience"], sm.pubKeyMeta["region"])
	if err != nil {
		return nil, err
	}

	var captchaReqArg []awsx.M
	if sm.captchaToken != "" && sm.yesCaptchaKey != "" {
		sm.log("  开始解决 CAPTCHA...")
		accessCode, err := solveCaptcha(sm.captchaToken, sm.yesCaptchaKey, sm.proxy, sm.log)
		if err != nil {
			return nil, fmt.Errorf("CAPTCHA: %v", err)
		}
		captchaReqArg = []awsx.M{{"captchaAccessCode": accessCode}}
	} else if sm.captchaToken != "" {
		return nil, fmt.Errorf("需要 CAPTCHA 但未配置 YesCaptcha Key")
	}

	resp, err := sm.exec(sm.stepID, sm.handle, []awsx.M{
		{"input_type": "PasswordRequestInput", "password": enc, "passwordString": nil, "successfullyEncrypted": "SUCCESSFUL", "errorLog": nil},
		{"input_type": "UserPreferencesRequestInput", "trustDevice": false},
		{"input_type": "UserEventRequestInput", "directoryId": sm.dirID, "userName": username,
			"userEvents": []awsx.M{{"input_type": "UserEvent", "eventType": "PAGE_SUBMIT", "pageName": "AUTHENTICATION", "timeSpentOnPage": 5000 + rand.Intn(5000)}}},
		{"input_type": "UserRequestInput", "username": username},
		{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()},
	}, "SUBMIT", captchaReqArg...)
	if err != nil {
		return nil, err
	}
	if wrd := awsx.Map(resp, "workflowResponseData"); wrd != nil {
		if enc := awsx.Map(wrd, "encryptionContextResponse"); enc != nil {
			if awsx.Map(enc, "publicKey") != nil {
				sm.publicKey = enc
				sm.pubKeyMeta["issuer"] = or_(awsx.Str(enc, "issuer"), sm.pubKeyMeta["issuer"])
				sm.pubKeyMeta["audience"] = or_(awsx.Str(enc, "audience"), sm.pubKeyMeta["audience"])
				sm.pubKeyMeta["region"] = or_(awsx.Str(enc, "region"), sm.pubKeyMeta["region"])
			}
		}
	}
	return resp, nil
}

func (sm *SigninSM) changePassword(username, newPW string) (awsx.M, error) {
	pubKey := awsx.Map(sm.publicKey, "publicKey")
	if pubKey == nil {
		pubKey = sm.publicKey
	}
	enc, err := encryptPasswordJWE(newPW, pubKey, sm.pubKeyMeta["issuer"], sm.pubKeyMeta["audience"], sm.pubKeyMeta["region"])
	if err != nil {
		return nil, err
	}
	return sm.exec(sm.stepID, sm.handle, []awsx.M{
		{"input_type": "UpdatePasswordRequestInput", "newPassword": enc, "successfullyEncrypted": "SUCCESSFUL", "errorLog": nil},
		{"input_type": "UserRequestInput", "username": username},
		{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()},
	}, "SUBMIT")
}

func (sm *SigninSM) mfaRegister(username, mfaHandle string) (string, string, error) {
	mfaURL := fmt.Sprintf("%s/platform/%s/mfa/register?workflowStateHandle=%s", sm.signinBase, sm.dirID, mfaHandle)
	if err := sm.session.doGet(mfaURL); err != nil {
		return "", "", fmt.Errorf("打开 MFA 注册页失败: %w", err)
	}

	mfaExec := func(step, handle string, inputs []awsx.M, action string) (awsx.M, string, string, error) {
		u := fmt.Sprintf("%s/platform/%s/mfa/api/register", sm.signinBase, sm.dirID)
		body := awsx.M{"stepId": step, "workflowStateHandle": handle, "inputs": inputs}
		if action != "" {
			body["actionId"] = action
		}
		code, resp, err := sm.session.postJSON(u, body, map[string]string{"Origin": sm.signinBase, "Referer": mfaURL})
		if err != nil {
			return nil, step, handle, fmt.Errorf("MFA 请求失败: %w", err)
		}
		if code >= 400 {
			return resp, step, handle, fmt.Errorf("MFA (%d): %s", code, logsafe.RemoteSummary(resp))
		}
		return resp, or_(awsx.Str(resp, "stepId"), step), or_(awsx.Str(resp, "workflowStateHandle"), handle), nil
	}

	_, step, handle, err := mfaExec("", mfaHandle, []awsx.M{{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()}}, "")
	if err != nil {
		return "", "", err
	}
	_, step, handle, err = mfaExec(step, handle, []awsx.M{
		{"input_type": "UserRequestInput", "username": username},
		{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()},
	}, "")
	if err != nil {
		return "", "", err
	}
	resp, step, handle, err := mfaExec(step, handle, []awsx.M{
		{"input_type": "MFATypeRequestInput", "mfaType": "TOTP"},
		{"input_type": "UserRequestInput", "username": username},
		{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()},
	}, "SUBMIT")
	if err != nil {
		return "", "", err
	}

	wrd := awsx.Map(resp, "workflowResponseData")
	tc := awsx.Map(wrd, "totpRegistrationConfigurationResponse")
	seed := awsx.Str(tc, "totpRegistrationRequestSeed")
	devID := awsx.Str(tc, "mfaDeviceId")
	if seed == "" {
		return "", "", fmt.Errorf("MFA 未返回 TOTP seed")
	}

	code := computeTOTP(seed)
	resp, step, handle, err = mfaExec(step, handle, []awsx.M{
		{"input_type": "TOTPRegistrationRequestInput", "totpRegistrationResponseCode": code, "mfaDeviceId": devID, "mfaType": "TOTP"},
		{"input_type": "UserRequestInput", "username": username},
		{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()},
	}, "SUBMIT")
	if err != nil {
		return "", "", err
	}

	desc := username + "'s MFA 1"
	if info := awsx.Map(awsx.Map(resp, "workflowResponseData"), "registeredMfaDeviceInfoResponse"); info != nil {
		if d := awsx.Str(info, "mfaDefaultDescription"); d != "" {
			desc = d
		}
	}
	resp, _, _, err = mfaExec(step, handle, []awsx.M{
		{"input_type": "MFADescriptionRequestInput", "mfaDescription": desc, "mfaDeviceId": devID},
		{"input_type": "UserRequestInput", "username": username},
		{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()},
	}, "SUBMIT")
	if err != nil {
		return "", "", err
	}

	redir := ""
	if r := awsx.Map(resp, "redirect"); r != nil {
		redir = awsx.Str(r, "url")
	}
	return seed, redir, nil
}

func (sm *SigninSM) resumeAfterMFA(redirectURL string) (awsx.M, error) {
	if err := sm.session.doGet(redirectURL); err != nil {
		return nil, fmt.Errorf("打开 MFA 恢复页失败: %w", err)
	}
	p, err := url.Parse(redirectURL)
	if err != nil {
		return nil, fmt.Errorf("解析 MFA 恢复地址失败: %w", err)
	}
	qs := p.Query()
	newHandle := qs.Get("workflowStateHandle")
	if newHandle == "" {
		return nil, fmt.Errorf("MFA resume 缺 handle")
	}
	sm.handle = newHandle
	sm.cookies()

	body := awsx.M{"stepId": "", "workflowStateHandle": newHandle,
		"inputs":    []awsx.M{{"input_type": "FingerPrintRequestInput", "fingerPrint": ssoFingerprint()}},
		"visitorId": sm.visitorID, "requestId": idgen.UUID()}
	if s := qs.Get("state"); s != "" {
		body["state"] = s
	}
	if r := qs.Get("workflowResultHandle"); r != "" {
		body["workflowResultHandle"] = r
	}

	u := fmt.Sprintf("%s/platform/%s/api/execute", sm.signinBase, sm.dirID)
	code, resp, err := sm.session.postJSON(u, body, map[string]string{"Origin": sm.signinBase, "Referer": sm.signinBase + "/"})
	if err != nil || code >= 400 {
		return nil, fmt.Errorf("resume (%d): %s", code, logsafe.RemoteSummary(resp))
	}
	if h := awsx.Str(resp, "workflowStateHandle"); h != "" {
		sm.handle = h
	}
	if s := awsx.Str(resp, "stepId"); s != "" {
		sm.stepID = s
	}
	return resp, nil
}

// ── Session Cookie (用于后续吊销) ──────────────────────────────

type SessionCookieInfo struct {
	AccessToken string `json:"access_token"`
	CSRFToken   string `json:"csrf_token"`
	VisitorID   string `json:"visitor_id"`
	ProfileArn  string `json:"profile_arn"`
	Region      string `json:"region"`
	KeyID       string `json:"key_id,omitempty"`
}

type CreateAPIKeyResult struct {
	RawKey  string
	Session SessionCookieInfo
}

// ── 吊销 API Key ────────────────────────────────────────────────

func RevokeAPIKeyBySession(sessionJSON string, proxy *config.Proxy, lg func(string)) error {
	var sess SessionCookieInfo
	if err := json.Unmarshal([]byte(sessionJSON), &sess); err != nil {
		return fmt.Errorf("解析 session cookie 失败: %w", err)
	}
	if sess.AccessToken == "" || sess.CSRFToken == "" {
		return fmt.Errorf("session cookie 缺少必要字段 (accessToken/csrfToken)")
	}

	httpClient := config.HTTPClient(proxy.WithSession())

	lg(fmt.Sprintf("  [Revoke] ListApiKeys (profile=%s region=%s)...", sess.ProfileArn[:min(40, len(sess.ProfileArn))], sess.Region))
	listResp, err := mgmtCallWithClient("ListApiKeys", awsx.M{
		"profileArn": sess.ProfileArn,
	}, sess.AccessToken, sess.CSRFToken, sess.VisitorID, sess.Region, httpClient)
	if err != nil {
		return fmt.Errorf("ListApiKeys: %v", err)
	}

	apiKeys := awsx.Arr(listResp, "apiKeys")
	if len(apiKeys) == 0 {
		lg("  [Revoke] 未找到任何 API Key")
		return nil
	}

	for _, k := range apiKeys {
		km, ok := k.(map[string]interface{})
		if !ok {
			continue
		}
		keyID := awsx.Str(km, "keyId")
		if keyID == "" {
			continue
		}
		lg(fmt.Sprintf("  [Revoke] 吊销 API Key: %s", keyID))
		_, err := mgmtCallWithClient("DeleteApiKey", awsx.M{
			"keyId":      keyID,
			"profileArn": sess.ProfileArn,
		}, sess.AccessToken, sess.CSRFToken, sess.VisitorID, sess.Region, httpClient)
		if err != nil {
			return fmt.Errorf("DeleteApiKey(%s): %v", keyID, err)
		}
		lg(fmt.Sprintf("  [Revoke] 已吊销: %s", keyID))
	}
	return nil
}

func RevokeAPIKeyByKeyID(keyID, sessionJSON string, proxy *config.Proxy, lg func(string)) error {
	var sess SessionCookieInfo
	if err := json.Unmarshal([]byte(sessionJSON), &sess); err != nil {
		return fmt.Errorf("解析 session cookie 失败: %w", err)
	}
	if sess.AccessToken == "" || sess.CSRFToken == "" {
		return fmt.Errorf("session cookie 缺少必要字段 (accessToken/csrfToken)")
	}

	httpClient := config.HTTPClient(proxy.WithSession())

	lg(fmt.Sprintf("  [Revoke] 吊销指定 API Key: %s", keyID))
	_, err := mgmtCallWithClient("DeleteApiKey", awsx.M{
		"keyId":      keyID,
		"profileArn": sess.ProfileArn,
	}, sess.AccessToken, sess.CSRFToken, sess.VisitorID, sess.Region, httpClient)
	if err != nil {
		return fmt.Errorf("DeleteApiKey(%s): %v", keyID, err)
	}
	lg(fmt.Sprintf("  [Revoke] 已吊销: %s", keyID))
	return nil
}

func RevokeAndRecreateAPIKey(username, otpPW, issuerURL, newPW, profileArn, profileRegion, yesCaptchaKey string, proxy *config.Proxy, lg func(string)) (*CreateAPIKeyResult, error) {
	lg(fmt.Sprintf("  [Revoke+Recreate] %s: 重新登录...", username))
	result, err := CreateAPIKeyForUserFull(username, otpPW, issuerURL, newPW, profileArn, profileRegion, yesCaptchaKey, proxy, lg)
	if err != nil {
		return nil, fmt.Errorf("登录失败: %v", err)
	}

	sessJSON, _ := json.Marshal(result.Session)
	if err := RevokeAPIKeyBySession(string(sessJSON), proxy, lg); err != nil {
		lg(fmt.Sprintf("  [Revoke+Recreate] 吊销旧 Key 失败（继续创建新 Key）: %v", err))
	}

	httpClient := config.HTTPClient(proxy.WithSession())
	lg(fmt.Sprintf("  [Revoke+Recreate] %s: CreateApiKey...", username))
	keyResp, err := mgmtCallWithClient("CreateApiKey", awsx.M{
		"profileArn": result.Session.ProfileArn,
		"label":      strings.ReplaceAll(username, "@", "-"),
	}, result.Session.AccessToken, result.Session.CSRFToken, result.Session.VisitorID, result.Session.Region, httpClient)
	if err != nil {
		return nil, fmt.Errorf("CreateApiKey: %v", err)
	}
	rawKey := awsx.Str(keyResp, "rawKey")
	if rawKey == "" {
		return nil, fmt.Errorf("CreateApiKey 无 rawKey")
	}
	result.RawKey = rawKey
	if kid := awsx.Str(keyResp, "keyId"); kid != "" {
		result.Session.KeyID = kid
	}
	lg(fmt.Sprintf("  [Revoke+Recreate] %s → 新 Key 创建成功", username))
	return result, nil
}

// ── 完整 API Key 创建 (对齐 aws_full_setup.py create_apikey_for_user) ─

func CreateAPIKeyForUser(username, otpPW, issuerURL, newPW, profileArn, profileRegion, yesCaptchaKey string, proxy *config.Proxy, lg func(string)) (string, error) {
	result, err := CreateAPIKeyForUserFull(username, otpPW, issuerURL, newPW, profileArn, profileRegion, yesCaptchaKey, proxy, lg)
	if err != nil {
		return "", err
	}
	return result.RawKey, nil
}

func CreateAPIKeyForUserFull(username, otpPW, issuerURL, newPW, profileArn, profileRegion, yesCaptchaKey string, proxy *config.Proxy, lg func(string)) (*CreateAPIKeyResult, error) {
	p, _ := url.Parse(issuerURL)
	dirID := ""
	if p.Hostname() != "" {
		dirID = strings.Split(p.Hostname(), ".")[0]
	}
	region := "us-east-1"
	vid := kiroVisitorID()

	// 固定 sessionId 的代理，整个用户流程用同一个 IP
	sessProxy := proxy.WithSession()
	httpClient := config.HTTPClient(sessProxy)
	if sessProxy != nil && sessProxy.IsSet() {
		lg(fmt.Sprintf("  [APIKey] %s: 使用代理 %s:%s", username, sessProxy.Host, sessProxy.Port))
	}

	lg(fmt.Sprintf("  [APIKey] %s: SSO 登录...", username))

	cv := pkceVerifier()
	cc := pkceChallenge(cv)

	loginResp, err := cborPostWithClient("InitiateLogin", awsx.M{
		"idp": "AWSIdC", "redirectUri": kiroRedirectURI, "state": idgen.UUID(),
		"codeChallenge": cc, "codeChallengeMethod": "S256", "startUrl": issuerURL,
	}, vid, httpClient)
	if err != nil {
		return nil, fmt.Errorf("InitiateLogin: %v", err)
	}
	rURL := awsx.Str(loginResp, "redirectUrl")
	appArn := awsx.Str(loginResp, "applicationArn")
	idcR := or_(awsx.Str(loginResp, "instanceRegion"), region)

	sm := newSigninSM(dirID, idcR, yesCaptchaKey, sessProxy, lg)

	_, loc1, err := sm.session.getLocation(rURL)
	if err != nil || loc1 == "" {
		return nil, fmt.Errorf("authorize 未 302")
	}
	if strings.HasPrefix(loc1, "/") {
		loc1 = "https://" + idcR + ".signin.aws" + loc1
	}
	_, loc2, err := sm.session.getLocation(loc1)
	if err != nil || loc2 == "" {
		return nil, fmt.Errorf("login 未 302")
	}
	if strings.HasPrefix(loc2, "/") {
		loc2 = "https://" + idcR + ".signin.aws" + loc2
	}
	if err := sm.loadLoginPage(loc2); err != nil {
		return nil, fmt.Errorf("加载登录页: %v", err)
	}

	if err := sm.init(); err != nil {
		return nil, fmt.Errorf("init: %v", err)
	}
	if err := sm.submitUsername(username); err != nil {
		return nil, fmt.Errorf("username: %v", err)
	}
	resp, err := sm.submitPassword(username, otpPW)
	if err != nil {
		return nil, fmt.Errorf("password: %v", err)
	}

	// MFA (通常已关闭，保留 fallback)
	if sm.stepID == "force-device-enrollment" {
		lg(fmt.Sprintf("  [APIKey] %s: MFA 注册...", username))
		redir := ""
		if r := awsx.Map(resp, "redirect"); r != nil {
			redir = awsx.Str(r, "url")
		}
		rp, _ := url.Parse(redir)
		_, mfaResume, err := sm.mfaRegister(username, rp.Query().Get("workflowStateHandle"))
		if err != nil {
			return nil, fmt.Errorf("MFA: %v", err)
		}
		resp, err = sm.resumeAfterMFA(mfaResume)
		if err != nil {
			return nil, fmt.Errorf("MFA resume: %v", err)
		}
	}

	// 改密码 (首次登录必触发)
	if sm.stepID == "get-new-password-for-change-password" {
		lg(fmt.Sprintf("  [APIKey] %s: 改密码...", username))
		resp, err = sm.changePassword(username, newPW)
		if err != nil {
			return nil, fmt.Errorf("changePW: %v", err)
		}
	}

	if sm.stepID != "end-of-workflow-success" {
		return nil, fmt.Errorf("登录未完成: step=%s", sm.stepID)
	}

	cbURL := ""
	if r := awsx.Map(resp, "redirect"); r != nil {
		cbURL = awsx.Str(r, "url")
	}
	cbP, _ := url.Parse(cbURL)
	authCode := cbP.Query().Get("code")
	oidcState := cbP.Query().Get("state")
	if authCode == "" {
		return nil, fmt.Errorf("callback 缺 code")
	}

	lg(fmt.Sprintf("  [APIKey] %s: Token 交换...", username))
	tokResp, err := cborPostWithClient("ExchangeToken", awsx.M{
		"code": authCode, "codeVerifier": cv, "idp": "AWSIdC",
		"redirectUri": kiroRedirectURI, "state": oidcState, "applicationArn": appArn, "idcRegion": idcR,
	}, vid, httpClient)
	if err != nil {
		return nil, fmt.Errorf("ExchangeToken: %v", err)
	}
	at := awsx.Str(tokResp, "accessToken")
	ct := awsx.Str(tokResp, "csrfToken")
	lg(fmt.Sprintf("  [APIKey] Token 交换成功 (accessToken=%d chars, csrf=%d chars)", len(at), len(ct)))

	// 先用 ListAvailableProfiles 验证 token + 获取 profile
	pArn := profileArn
	pReg := profileRegion
	for _, r := range kiroMgmtRegionList {
		pr, e := mgmtCallWithClient("ListAvailableProfiles", awsx.M{}, at, ct, vid, r, httpClient)
		if e != nil {
			lg(fmt.Sprintf("  [APIKey] ListAvailableProfiles(%s) 失败: %v", r, e))
			continue
		}
		if ps := awsx.Arr(pr, "profiles"); len(ps) > 0 {
			foundArn := awsx.Str(ps[0].(map[string]interface{}), "arn")
			if pArn == "" {
				pArn = foundArn
			}
			parts := strings.Split(foundArn, ":")
			if len(parts) > 3 {
				pReg = parts[3]
			}
			// 检查 apiKeys toggle
			if opts := awsx.Map(ps[0].(map[string]interface{}), "optInFeatures"); opts != nil {
				if ak := awsx.Map(opts, "apiKeys"); ak != nil {
					lg(fmt.Sprintf("  [APIKey] apiKeys toggle: %s", awsx.Str(ak, "toggle")))
				}
			}
			break
		}
	}
	if pArn == "" {
		return nil, fmt.Errorf("无可用 Profile")
	}
	if pReg == "" {
		pReg = region
	}

	sessInfo := SessionCookieInfo{
		AccessToken: at,
		CSRFToken:   ct,
		VisitorID:   vid,
		ProfileArn:  pArn,
		Region:      pReg,
	}

	lg(fmt.Sprintf("  [APIKey] %s: CreateApiKey (profile=%s region=%s)...", username, pArn[:min(40, len(pArn))], pReg))
	keyResp, err := mgmtCallWithClient("CreateApiKey", awsx.M{
		"profileArn": pArn, "label": strings.ReplaceAll(username, "@", "-"),
	}, at, ct, vid, pReg, httpClient)
	if err != nil {
		return nil, fmt.Errorf("CreateApiKey: %v", err)
	}
	rawKey := awsx.Str(keyResp, "rawKey")
	if rawKey == "" {
		return nil, fmt.Errorf("CreateApiKey 无 rawKey")
	}
	if kid := awsx.Str(keyResp, "keyId"); kid != "" {
		sessInfo.KeyID = kid
	}
	lg(fmt.Sprintf("  [APIKey] %s → 创建成功 (SHA256 前缀 %s)", username, logsafe.KeyFingerprint(rawKey)))
	return &CreateAPIKeyResult{RawKey: rawKey, Session: sessInfo}, nil
}
