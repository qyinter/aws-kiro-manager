package idgen

import (
	"strings"
	"testing"
)

func TestAlnumShape(t *testing.T) {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for _, n := range []int{1, 6, 32} {
		s := Alnum(n)
		if len(s) != n {
			t.Fatalf("Alnum(%d) 长度为 %d", n, len(s))
		}
		for _, c := range s {
			if !strings.ContainsRune(charset, c) {
				t.Fatalf("Alnum(%d)=%q 含非法字符 %q", n, s, c)
			}
		}
	}
}

// Group 名靠这 6 位去重，撞名就是一次开号失败，所以这里要确认它真的在变。
func TestAlnumUnique(t *testing.T) {
	seen := make(map[string]bool, 10000)
	for range 10000 {
		s := Alnum(6)
		if seen[s] {
			t.Fatalf("10000 次内出现重复: %q", s)
		}
		seen[s] = true
	}
}

// 取模偏置会让靠前的字符明显偏多，均匀时每个字符约 1/62。
func TestAlnumNoModuloBias(t *testing.T) {
	const n = 62 * 2000
	freq := make(map[rune]int, 62)
	for _, c := range Alnum(n) {
		freq[c]++
	}
	if len(freq) != 62 {
		t.Fatalf("只出现了 %d 种字符，期望 62 种", len(freq))
	}
	lo, hi := 2000*0.85, 2000*1.15
	for c, got := range freq {
		if float64(got) < lo || float64(got) > hi {
			t.Errorf("字符 %q 出现 %d 次，超出 [%.0f, %.0f]", c, got, lo, hi)
		}
	}
}
