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
