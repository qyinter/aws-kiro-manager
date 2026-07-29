package config

import (
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Proxy 是全局动态代理配置。开号、存活检测、额度采样等所有出站请求都通过它，
// 保证同一批操作走同一个出口 IP。零值 / nil 表示不走代理。

type Proxy struct {
	Host     string
	Port     string
	Username string
	Password string
}

func (pc *Proxy) IsSet() bool {
	return pc != nil && pc.Host != "" && pc.Port != ""
}

func (pc *Proxy) WithSession() *Proxy {
	if pc == nil || !pc.IsSet() {
		return pc
	}
	cp := *pc
	cp.Username = strings.ReplaceAll(pc.Username, "{{sessionId}}", fmt.Sprintf("%d", rand.Int63()))
	return &cp
}

func (pc *Proxy) Transport() *http.Transport {
	if !pc.IsSet() {
		return nil
	}
	host := strings.Trim(strings.TrimSpace(pc.Host), "[]")
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, strings.TrimSpace(pc.Port))}
	if pc.Username != "" || pc.Password != "" {
		proxyURL.User = url.UserPassword(pc.Username, pc.Password)
	}
	return &http.Transport{Proxy: http.ProxyURL(proxyURL)}
}

func HTTPClient(proxy *Proxy) *http.Client {
	c := &http.Client{Timeout: 30 * time.Second}
	if proxy != nil && proxy.IsSet() {
		c.Transport = proxy.Transport()
	}
	return c
}
