package api

import (
	"kiro-manager/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
)

// 单独开超刷会真的去打 AWS，所以这里只守住走到网络之前的两道门：
// 不存在的母号要 404，非管理员要 403——两者都必须在建 Provisioner 之前就返回。
func TestPoolOverageGuards(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	bob, err := s.CreateUser("bob", 1, 10, 50, 0, "")
	if err != nil {
		t.Fatal(err)
	}

	call := func(apiKey, poolID string) int {
		req := httptest.NewRequest("POST", "/api/pool/"+poolID+"/overage", strings.NewReader(`{"enabled":true}`))
		req.Header.Set("X-API-Key", apiKey)
		req.SetPathValue("id", poolID)
		w := httptest.NewRecorder()
		withAuth(s, hPoolOverage(s))(w, req)
		return w.Code
	}

	if code := call("admin-key", "no-such-pool"); code != 404 {
		t.Fatalf("不存在的母号应返回 404，得到 %d", code)
	}
	id, _ := s.AddPool("AK", "SK", "us-east-1", "p")
	if code := call(bob.SecretKey, id); code != 403 {
		t.Fatalf("非管理员应返回 403，得到 %d", code)
	}
}
