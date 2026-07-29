// Package httpx 提供出站请求的 SSRF 防护：拒绝把请求打到内网、回环等
// 不可公网路由的地址。Webhook 推送和验证码图片下载都走这里。
package httpx

import (
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"
)

// SafeTransport is an http.Transport whose dialer re-checks the resolved
// destination IP just before connecting, rejecting internal/loopback targets.
// This runs for every connection attempt after DNS resolution, so it also
// defeats DNS rebinding between validateWebhookURL and the actual request.
func SafeTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout: 15 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip == nil || IsDisallowedIP(ip) {
				return fmt.Errorf("拒绝连接到内网或本机地址")
			}
			return nil
		},
	}
	return &http.Transport{
		// Webhook deliberately ignores HTTP(S)_PROXY. A proxy resolves and connects
		// on behalf of this service and can therefore bypass the local IP guard.
		Proxy:       nil,
		DialContext: dialer.DialContext,
	}
}

// IsDisallowedIP reports whether ip must never be the target of an outbound
// webhook request. It blocks loopback, link-local, private (RFC1918 / RFC4193),
// carrier-grade NAT, unspecified, and multicast addresses — i.e. anything not
// safely routable on the public internet. This is the core SSRF guard.
func IsDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	if ip.IsPrivate() { // 10/8, 172.16/12, 192.168/16, fc00::/7
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true // 100.64.0.0/10 carrier-grade NAT
	}
	return false
}
