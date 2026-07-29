// Package idgen 集中生成各类随机标识：数据库主键、用户密钥和 UUID。
// 全部基于 crypto/rand，不要改成 math/rand——密钥和兑换码依赖它不可预测。
package idgen

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// ID 生成 32 位十六进制字符串，用作各张表的主键。
func ID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Key 生成带前缀的用户密钥，如 usr-xxxx / adm-xxxx。
func Key(prefix string) string {
	b := make([]byte, 20)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// Alnum 生成 n 位大小写字母 + 数字的随机串。用于远端资源名去重（如 Identity
// Center 的 Group 名），62 个字符的熵密度比 hex 高，6 位就够覆盖同分钟重名。
func Alnum(n int) string {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	// 256 不是 62 的整数倍，直接取模会让靠前的字符概率偏高。丢弃 >=248 的字节。
	const limit = 256 - 256%len(charset)
	out := make([]byte, 0, n)
	buf := make([]byte, n)
	for len(out) < n {
		rand.Read(buf)
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, charset[int(b)%len(charset)])
			if len(out) == n {
				break
			}
		}
	}
	return string(out)
}

// UUID 生成 v4 UUID，用于需要伪装成客户端标识的远端请求。
func UUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
