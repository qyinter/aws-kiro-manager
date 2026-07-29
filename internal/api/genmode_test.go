package api

import (
	"encoding/json"
	"kiro-manager/internal/config"
	"kiro-manager/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
)

func addPoolReq(t *testing.T, s *store.Store, body string) (int, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/pool", strings.NewReader(body))
	req.Header.Set("X-API-Key", "admin-key")
	w := httptest.NewRecorder()
	withAuth(s, hAddPool(s))(w, req)
	resp := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	return w.Code, resp
}

func TestAddPoolGenMode(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")

	// 不传模式 = 沿用默认的 Group。
	code, resp := addPoolReq(t, s, `{"access_key":"AK1","secret_key":"SK1"}`)
	if code != 200 {
		t.Fatalf("添加母号失败: %d %v", code, resp)
	}
	p, _ := s.GetPool(resp["id"].(string))
	if p.GenMode != config.GenModeGroup {
		t.Fatalf("默认模式应为 group，得到 %q", p.GenMode)
	}

	code, resp = addPoolReq(t, s, `{"access_key":"AK2","secret_key":"SK2","gen_mode":"user"}`)
	if code != 200 {
		t.Fatalf("添加单用户模式母号失败: %d %v", code, resp)
	}
	p, _ = s.GetPool(resp["id"].(string))
	if p.GenMode != config.GenModeUser {
		t.Fatalf("模式应为 user，得到 %q", p.GenMode)
	}

	// 批量导入的每一行都跟着这次选择的模式。
	code, resp = addPoolReq(t, s, `{"batch":"AK3 SK3 us-east-1 备注三\nAK4 SK4","gen_mode":"user"}`)
	if code != 200 {
		t.Fatalf("批量导入失败: %d %v", code, resp)
	}
	if imported, _ := resp["imported"].(float64); imported != 2 {
		t.Fatalf("批量导入数量错误: %v", resp["imported"])
	}
	list, _ := s.ListPool()
	for _, e := range list {
		if e.AccessKey == "AK3" || e.AccessKey == "AK4" {
			if e.GenMode != config.GenModeUser {
				t.Fatalf("批量导入的 %s 模式应为 user，得到 %q", e.AccessKey, e.GenMode)
			}
		}
	}

	// 脏模式值应当被拒绝，而不是悄悄按默认值写进去。
	if code, _ = addPoolReq(t, s, `{"access_key":"AK5","secret_key":"SK5","gen_mode":"whatever"}`); code != 400 {
		t.Fatalf("非法 gen_mode 应返回 400，得到 %d", code)
	}
}

func patchPoolReq(t *testing.T, s *store.Store, id, body string) int {
	t.Helper()
	req := httptest.NewRequest("PATCH", "/api/pool/"+id, strings.NewReader(body))
	req.Header.Set("X-API-Key", "admin-key")
	req.SetPathValue("id", id)
	w := httptest.NewRecorder()
	withAuth(s, hPatchPool(s))(w, req)
	return w.Code
}

func TestPatchPoolGenMode(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	id, _ := s.AddPool("AK", "SK", "us-east-1", "p")

	if code := patchPoolReq(t, s, id, `{"gen_mode":"user"}`); code != 200 {
		t.Fatalf("切换模式失败: %d", code)
	}
	p, _ := s.GetPool(id)
	if p.GenMode != config.GenModeUser || p.Status != "active" {
		t.Fatalf("只改模式不应动状态: mode=%q status=%q", p.GenMode, p.Status)
	}

	// 只改状态时模式保持不变。
	if code := patchPoolReq(t, s, id, `{"status":"disabled"}`); code != 200 {
		t.Fatalf("禁用母号失败: %d", code)
	}
	p, _ = s.GetPool(id)
	if p.Status != "disabled" || p.GenMode != config.GenModeUser {
		t.Fatalf("只改状态不应动模式: mode=%q status=%q", p.GenMode, p.Status)
	}

	if code := patchPoolReq(t, s, id, `{"gen_mode":"nope"}`); code != 400 {
		t.Fatalf("非法 gen_mode 应返回 400，得到 %d", code)
	}
	if code := patchPoolReq(t, s, id, `{}`); code != 400 {
		t.Fatalf("空请求应返回 400，得到 %d", code)
	}
	if code := patchPoolReq(t, s, id, `{"status":"exhausted"}`); code != 400 {
		t.Fatalf("exhausted 只能由检测程序维护，应返回 400，得到 %d", code)
	}
}
