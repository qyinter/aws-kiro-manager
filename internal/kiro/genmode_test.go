package kiro

import (
	"errors"
	"testing"
)

// 单用户模式靠错误里的措辞区分「订阅位置分完了」和「这次调用不走运」。
// 限流也常带 limit 字样，必须判成非位置耗尽，否则一次 429 就会让整批号提前收工。
func TestIsSeatExhausted(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		{"订阅分配失败（重试已用尽）: ServiceQuotaExceededException", true},
		{"订阅分配失败（重试已用尽）: You have reached the maximum number of subscriptions", true},
		{"订阅分配失败（重试已用尽）: no available seats in this subscription", true},
		{"订阅分配失败（重试已用尽）: ThrottlingException: Rate exceeded", false},
		{"订阅分配失败（重试已用尽）: TooManyRequestsException", false},
		{"订阅分配失败（重试已用尽）: Too many requests, please wait before trying again.", false},
		{"订阅分配失败（重试已用尽）", false},
		{"当前 AWS 账号没有权限开通订阅", false},
	}
	for _, c := range cases {
		if got := isSeatExhausted(errors.New(c.msg)); got != c.want {
			t.Errorf("isSeatExhausted(%q) = %v，期望 %v", c.msg, got, c.want)
		}
	}
	if isSeatExhausted(nil) {
		t.Error("nil 错误不该判为位置耗尽")
	}
}

// Group 模式和单用户模式共用同一套「没权限」口径。上层 checker 靠错误里的
// 「没有权限」决定要不要禁用母号，所以任何一种权限措辞漏判，母号都会带着开不了
// 订阅的权限继续被排进开号队列。
func TestIsNotAuthorized(t *testing.T) {
	authorized := []string{
		"Your account is not authorized to make this call",
		"AccessDeniedException",
		"User is not authorized to perform: q:CreateAssignment",
		"UnauthorizedException",
		"Access Denied",
	}
	for _, m := range authorized {
		if !isNotAuthorized(m) {
			t.Errorf("isNotAuthorized(%q) 应为 true", m)
		}
	}
	notAuthorized := []string{
		"ValidationException: groupId is invalid",
		"ServiceQuotaExceededException",
		"ThrottlingException",
		"",
	}
	for _, m := range notAuthorized {
		if isNotAuthorized(m) {
			t.Errorf("isNotAuthorized(%q) 应为 false", m)
		}
	}
}

// AWS 有些接口只回裸 __type 不回 message。丢掉它错误里就只剩一个状态码，
// 权限判定和人工排障同时失去依据。
func TestRemoteMessage(t *testing.T) {
	cases := []struct {
		name string
		in   map[string]interface{}
		want string
	}{
		{"message 字段", map[string]interface{}{"message": "boom"}, "boom"},
		{"大写 Message 字段", map[string]interface{}{"Message": "boom"}, "boom"},
		{"只有 __type 时退回类型名", map[string]interface{}{"__type": "AccessDeniedException"}, "AccessDeniedException"},
		{"message 优先于 __type", map[string]interface{}{"message": "boom", "__type": "AccessDeniedException"}, "boom"},
		{"空响应", map[string]interface{}{}, ""},
		{"nil 响应", nil, ""},
	}
	for _, c := range cases {
		if got := remoteMessage(c.in); got != c.want {
			t.Errorf("%s: remoteMessage() = %q，期望 %q", c.name, got, c.want)
		}
	}
}

// 只回 __type 的 AccessDeniedException 是这次漏判的实际形态：Group 模式以前
// 既不读 __type、匹配串又大小写敏感，两处叠加让它落到 "[400] 分配失败"。
func TestNotAuthorizedFromTypeOnlyResponse(t *testing.T) {
	r := map[string]interface{}{"__type": "AccessDeniedException"}
	if !isNotAuthorized(remoteMessage(r)) {
		t.Error("只带 __type 的 AccessDeniedException 应判为没权限")
	}
}

// 订阅分配是账号级限流，被限流时要退避重发 CreateAssignment，而不是当成
// 普通失败立刻改发 UpdateAssignment。这里守住限流文案的识别。
func TestIsThrottled(t *testing.T) {
	throttled := []string{
		"Too many requests, please wait before trying again.",
		"ThrottlingException",
		"Rate exceeded",
		"Slow down",
	}
	for _, m := range throttled {
		if !isThrottled(m) {
			t.Errorf("isThrottled(%q) 应为 true", m)
		}
	}
	notThrottled := []string{
		"ServiceQuotaExceededException",
		"Your account is not authorized to make this call",
		"",
	}
	for _, m := range notThrottled {
		if isThrottled(m) {
			t.Errorf("isThrottled(%q) 应为 false", m)
		}
	}
}
