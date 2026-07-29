package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"kiro-manager/internal/checker"
	"kiro-manager/internal/idgen"
	"kiro-manager/internal/store"
	"kiro-manager/internal/usage"
	"kiro-manager/internal/webhook"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// ── SigV4 签名验证 ──────────────────────────────────────────────

func setupPurchaseTest(t *testing.T) (*store.Store, string, string, string) {
	t.Helper()
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	s.EnsureAdmin("admin-key")

	poolA, _ := s.AddPool("AK_A", "SK_A", "us-east-1", "母号A")
	poolB, _ := s.AddPool("AK_B", "SK_B", "us-east-1", "母号B")

	// 母号A 导入 10 个 key
	for i := 0; i < 10; i++ {
		s.ImportKeys("", poolA, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_a_%d", i), Account: fmt.Sprintf("a%d", i)}})
	}
	// 母号B 导入 10 个 key
	for i := 0; i < 10; i++ {
		s.ImportKeys("", poolB, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_b_%d", i), Account: fmt.Sprintf("b%d", i)}})
	}

	return s, poolA, poolB, "admin-key"
}

func doPurchase(t *testing.T, s *store.Store, userKey string, count int) (int, []string) {
	t.Helper()
	handler := withAuth(s, hPurchase(s))
	body := fmt.Sprintf(`{"count":%d,"client_order_id":%q}`, count, idgen.ID())
	req := httptest.NewRequest("POST", "/api/my/purchase", strings.NewReader(body))
	req.Header.Set("X-API-Key", userKey)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler(w, req)

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)

	if w.Code != 200 {
		return 0, nil
	}

	purchased := 0
	if v, ok := resp["purchased"].(float64); ok {
		purchased = int(v)
	}
	var keys []string
	if ks, ok := resp["keys"].([]interface{}); ok {
		for _, k := range ks {
			if km, ok := k.(map[string]interface{}); ok {
				keys = append(keys, km["key"].(string))
			}
		}
	}
	return purchased, keys
}

// 复现线上现象：一个余额已花光（max_quota=0）的预留用户，永远买不了 Key，
// 却因 reserved>0 在每个池里锁住库存，把真正有余额的预留用户挡在门外。
// 修复后：零余额用户不再参与预留锁定，其余预留用户先到先得。
func TestReservationIgnoresZeroBalanceUsers(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")

	// 三个预留用户各预留 1，共同盯着一个只有 2 个 Key 的池。
	broke, _ := s.CreateUser("broke", 1, 3, 0, 1, "")   // 余额 0：永远买不了
	payer, _ := s.CreateUser("payer", 1, 3, 100, 1, "") // 有余额
	_, _ = s.CreateUser("other", 1, 3, 100, 1, "")      // 有余额

	pool, _ := s.AddPool("AK", "SK", "us-east-1", "P")
	for i := 0; i < 2; i++ {
		s.ImportKeys("", pool, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_%d", i), Account: fmt.Sprintf("a%d", i)}})
	}

	// 修复前：payer 可提取 = 2 - (broke 1 + other 1) = 0，被零余额用户锁死。
	// 修复后：broke 不计入锁定，payer 可提取 = 2 - other(1) = 1。
	if got, _ := doPurchase(t, s, payer.SecretKey, 1); got != 1 {
		t.Fatalf("有余额的预留用户应先到先得拿到 1 个，实际 %d（若为 0 说明零余额用户仍在幽灵锁定）", got)
	}

	// 零余额用户即使发起提取也拿不到（余额不足）。
	if got, _ := doPurchase(t, s, broke.SecretKey, 1); got != 0 {
		t.Errorf("零余额用户不应能提取任何 Key，实际 %d", got)
	}
}

// 复现线上现象：两个都有余额的预留用户各有 1 个未兑现预留，抢同一个只有
// 1 个 Key 的池，彼此的预留把对方压成 0，谁都拉不动（死锁）。
// 修复后：先到先得——先提取的人拿到唯一的 Key，另一人这轮拿 0，不再死锁。
func TestReservationFirstComeWhenContested(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")

	a, _ := s.CreateUser("res-a", 1, 3, 100, 1, "")
	b, _ := s.CreateUser("res-b", 1, 3, 100, 1, "")

	pool, _ := s.AddPool("AK", "SK", "us-east-1", "P")
	s.ImportKeys("", pool, []store.APIKey{{KeyValue: "ksk_only", Account: "a0"}}) // 只有 1 个 Key

	// 修复前：a 可提取 = 1 - b 的预留(1) = 0，b 同理 = 0，谁都拉不动。
	// 修复后：先提取的 a 拿到唯一 1 个。
	if gotA, _ := doPurchase(t, s, a.SecretKey, 1); gotA != 1 {
		t.Fatalf("先提取的预留用户应拿到唯一 1 个 Key，实际 %d（0 说明仍死锁）", gotA)
	}
	// Key 已被先到者取走，后到的 b 这轮拿不到。
	if gotB, _ := doPurchase(t, s, b.SecretKey, 1); gotB != 0 {
		t.Errorf("Key 已被先到者取走，后到者本轮应拿 0，实际 %d", gotB)
	}
}

func TestPurchaseMinMax(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// min=3, max=5, quota=100, reserved=0
	u, _ := s.CreateUser("buyer", 3, 5, 100, 0, "")

	// 请求低于最小值必须拒绝，不能静默扩大后多扣费。
	n, keys := doPurchase(t, s, u.SecretKey, 1)
	if n != 0 || len(keys) != 0 {
		t.Errorf("请求1但min=3，应拒绝且不出Key，得到%d", n)
	}
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", u.ID).Scan(&quota)
	if quota != 100 {
		t.Errorf("低于最小提取量不应扣费，余额应为100，得到%d", quota)
	}

	// 合法请求 3 个后，请求 10 个时每母号上限合计还剩 7。
	n1, _ := doPurchase(t, s, u.SecretKey, 3)
	if n1 != 3 {
		t.Fatalf("合法请求3个失败，得到%d", n1)
	}
	n2, _ := doPurchase(t, s, u.SecretKey, 10)
	if n2 != 7 {
		t.Errorf("请求10，每母号5×2=10减已拉3=7，期望7，得到%d", n2)
	}
}

func TestPurchaseReservedUser(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// 预留用户: reserved=4, max_purchase=6
	// reserved=4 锁定保底，max_purchase=6 是每母号总上限
	vip, _ := s.CreateUser("vip", 1, 6, 100, 4, "")

	// max_purchase=6/母号，2母号=12，一次请求即可全拉
	n1, _ := doPurchase(t, s, vip.SecretKey, 20)
	if n1 != 12 {
		t.Errorf("max_purchase=6×2母号=12，期望12，得到%d", n1)
	}

	// 两个母号都拉满了，不能再拉
	n2, _ := doPurchase(t, s, vip.SecretKey, 10)
	if n2 != 0 {
		t.Errorf("两母号都拉满，不应再拉，得到%d", n2)
	}
}

func TestPurchaseOpenPoolWithReservation(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// 先创建预留用户: reserved=7（每个母号锁7个）
	s.CreateUser("vip1", 1, 100, 100, 7, "")

	// 散户: reserved=0
	casual, _ := s.CreateUser("casual", 1, 100, 100, 0, "")

	// 每个母号10个，预留7，散户每个母号只能拉3个，2个母号=6
	n, keys := doPurchase(t, s, casual.SecretKey, 20)
	if n != 6 {
		t.Errorf("每个母号10-7=3，2母号=6，期望6，得到%d", n)
	}
	if len(keys) != 6 {
		t.Errorf("key数量期望6，得到%d", len(keys))
	}
}

func TestReservedUserCannotConsumeOthersReservation(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// 每个母号10个。A只预留1个，B预留9个。
	a, _ := s.CreateUser("vip-small", 1, 10, 100, 1, "")
	b, _ := s.CreateUser("vip-large", 1, 10, 100, 9, "")

	// A不能因为自己是预留用户就拿走B的9个预留；每个母号最多拿1个。
	nA, _ := doPurchase(t, s, a.SecretKey, 20)
	if nA != 2 {
		t.Fatalf("A每母号只能拿自己的1个预留，期望2，得到%d", nA)
	}

	// B的预留仍然完整，每个母号可拿9个。
	nB, _ := doPurchase(t, s, b.SecretKey, 20)
	if nB != 18 {
		t.Fatalf("B的预留不应被A占用，期望18，得到%d", nB)
	}
}

func TestPurchaseReservationBlocksCasual(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// 预留用户锁满: reserved=10（每个母号全锁）
	s.CreateUser("vip_full", 1, 100, 100, 10, "")

	// 散户尝试拉
	casual, _ := s.CreateUser("casual2", 1, 100, 100, 0, "")

	n, _ := doPurchase(t, s, casual.SecretKey, 5)
	if n != 0 {
		t.Errorf("母号全被锁定，散户应拉0，得到%d", n)
	}
}

func TestPurchaseMultiReservation(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// 两个预留用户各锁3
	s.CreateUser("vip_a", 1, 100, 100, 3, "")
	s.CreateUser("vip_b", 1, 100, 100, 3, "")
	// TotalReserved = 6

	// 散户: 每个母号10-6=4，2母号=8
	casual, _ := s.CreateUser("casual3", 1, 100, 100, 0, "")

	n, _ := doPurchase(t, s, casual.SecretKey, 20)
	if n != 8 {
		t.Errorf("每个母号10-6=4，2母号=8，期望8，得到%d", n)
	}
}

func TestPurchaseQuotaExhausted(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// quota=3，只能拉3个
	u, _ := s.CreateUser("limited", 1, 100, 3, 0, "")

	n, _ := doPurchase(t, s, u.SecretKey, 10)
	if n != 3 {
		t.Errorf("quota=3，期望3，得到%d", n)
	}

	// 再拉应该 403
	n2, _ := doPurchase(t, s, u.SecretKey, 5)
	if n2 != 0 {
		t.Errorf("配额用完，期望0，得到%d", n2)
	}
}

func TestPurchaseNoDuplicates(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	u1, _ := s.CreateUser("user1", 1, 10, 100, 0, "")
	u2, _ := s.CreateUser("user2", 1, 10, 100, 0, "")

	_, keys1 := doPurchase(t, s, u1.SecretKey, 5)
	_, keys2 := doPurchase(t, s, u2.SecretKey, 5)

	seen := map[string]bool{}
	for _, k := range keys1 {
		seen[k] = true
	}
	for _, k := range keys2 {
		if seen[k] {
			t.Errorf("重复分配 key: %s", k)
		}
	}
}

func TestPurchaseAfterReservedUserPulled(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// 预留用户 reserved=7, max_purchase=20（单次够拉满）
	vip, _ := s.CreateUser("vip", 1, 20, 100, 7, "")
	// 散户
	casual, _ := s.CreateUser("casual", 1, 100, 100, 0, "")

	// 预留用户拉满: 每母号上限=max_purchase=20，但母号只有10个key
	// 全部拉走 10+10=20
	n1, _ := doPurchase(t, s, vip.SecretKey, 40)
	if n1 != 20 {
		t.Errorf("预留用户应拉20(每母号10)，得到%d", n1)
	}

	// 全部拉走了，散户拿不到
	n2, _ := doPurchase(t, s, casual.SecretKey, 20)
	if n2 != 0 {
		t.Errorf("全部拉走散户应得0，得到%d", n2)
	}
}

func TestPurchasePartialReservedPulled(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// 预留用户 reserved=5, max_purchase=5 (每母号上限5)
	vip, _ := s.CreateUser("vip", 1, 5, 100, 5, "")
	casual, _ := s.CreateUser("casual", 1, 100, 100, 0, "")

	// 散户先拉5：每母号10-5(预留)=5可用，2母号共10，请求5
	n1, _ := doPurchase(t, s, casual.SecretKey, 5)
	if n1 != 5 {
		t.Errorf("散户初始应拉5，得到%d", n1)
	}

	// 预留用户拉: max_purchase=5/母号，2个母号共10，一次请求全拉
	n2, _ := doPurchase(t, s, vip.SecretKey, 20)
	if n2 != 10 {
		t.Errorf("预留用户应拉10(每母号5×2)，得到%d", n2)
	}
	// 两个母号都拉满了
	n3, _ := doPurchase(t, s, vip.SecretKey, 20)
	if n3 != 0 {
		t.Errorf("预留用户都拉满应得0，得到%d", n3)
	}

	// 散户应能拉到剩余的
	n4, _ := doPurchase(t, s, casual.SecretKey, 20)
	if n4 != 5 {
		t.Errorf("预留拉完后散户应得剩余5个，得到%d", n4)
	}
}

func TestPurchaseAdminPreservesReservation(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	// 预留用户锁定部分库存: reserved=7（每母号锁7，2母号共锁14，公共余量6）
	s.CreateUser("vip_partial", 1, 100, 100, 7, "")

	// 管理员出库同样不能消耗用户预留，只能拿到公共余量6个
	n1, keys := doPurchase(t, s, "admin-key", 20)
	if n1 != 6 {
		t.Errorf("管理员应只拿到未预留的6个，得到%d", n1)
	}
	if len(keys) != 6 {
		t.Errorf("管理员 key 数量期望6，得到%d", len(keys))
	}

	// 公共余量耗尽后，剩余库存全部为用户预留，管理员应得0
	n2, _ := doPurchase(t, s, "admin-key", 20)
	if n2 != 0 {
		t.Errorf("剩余全部为预留时管理员应得0，得到%d", n2)
	}
}

// ── 集成测试：Key 归属与状态 ────────────────────────────────────

func TestImportKeysNoUserBinding(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	// ImportKeys 传空 userID
	s.ImportKeys("", poolID, []store.APIKey{
		{KeyValue: "ksk_test_1", Account: "acc1"},
		{KeyValue: "ksk_test_2", Account: "acc2"},
		{KeyValue: "ksk_test_3", Account: "acc3"},
	})

	all, _ := s.ListKeys("")
	for _, k := range all {
		if k.UserID != "" {
			t.Errorf("ImportKeys 不应绑 user_id，key=%s 却绑了 user_id=%s", k.KeyValue, k.UserID)
		}
		if k.Status != "active" {
			t.Errorf("ImportKeys 新 key 应为 active，key=%s 状态=%s", k.KeyValue, k.Status)
		}
	}

	// 确认 GetUnassignedActiveKeys 能查到
	unassigned, _ := s.GetUnassignedActiveKeys()
	if len(unassigned) != 3 {
		t.Errorf("应有3个未分配 key，得到%d", len(unassigned))
	}
}

func TestImportKeysIgnoresUserID(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	// 即使 store.APIKey 结构体自带 UserID 也应被空 userID 参数覆盖
	// （因为 ImportKeys 参数优先，k.UserID 只在非空时覆盖）
	// 但开号流程构造的 store.APIKey 不设 UserID，所以 uid="" 生效
	s.ImportKeys("", poolID, []store.APIKey{
		{KeyValue: "ksk_no_bind", Account: "acc1", UserID: ""},
	})

	all, _ := s.ListKeys("")
	if len(all) != 1 {
		t.Fatalf("应有1个 key，得到%d", len(all))
	}
	if all[0].UserID != "" {
		t.Errorf("user_id 应为空，得到 %q", all[0].UserID)
	}
}

func TestRunGenerateKeysUnbound(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	// 模拟 RunGenerate 最后的写入逻辑（不调真实 AWS，只测 DB 部分）
	var adminID string
	s.DB().QueryRow("SELECT id FROM users WHERE is_admin=1 LIMIT 1").Scan(&adminID)
	if adminID == "" {
		t.Fatal("admin 不存在")
	}

	// 这是 RunGenerate 实际执行的：ImportKeys("", pool.ID, keys)
	keys := []store.APIKey{
		{KeyValue: "ksk_gen_1", Account: "u_gen1", Password: "pw1", IssuerURL: "https://example.com/start"},
		{KeyValue: "ksk_gen_2", Account: "u_gen2", Password: "pw2", IssuerURL: "https://example.com/start"},
		{KeyValue: "ksk_gen_3", Account: "u_gen3", Password: "pw3", IssuerURL: "https://example.com/start"},
	}
	store_n, _ := s.ImportKeys("", poolID, keys)
	if store_n != 3 {
		t.Errorf("应导入3个，得到%d", store_n)
	}

	// 验证: 全部 user_id 为空、status 为 active
	all, _ := s.ListKeys("")
	for _, k := range all {
		if k.UserID != "" {
			t.Errorf("开号后 key 不应绑 user_id，key=%s 绑了 %q", k.KeyValue, k.UserID)
		}
		if k.UserName != "" {
			t.Errorf("开号后 key 不应有 user_name，key=%s 有 %q", k.KeyValue, k.UserName)
		}
		if k.Status != "active" {
			t.Errorf("开号后 key 应为 active，key=%s 状态=%s", k.KeyValue, k.Status)
		}
	}

	// 验证: admin 的 max_quota 没变（不应扣配额）
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", adminID).Scan(&quota)
	if quota != 999999 {
		t.Errorf("开号不应扣 admin 配额，max_quota 应为999999，得到%d", quota)
	}
}

func TestPurchaseMarksSold(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	u, _ := s.CreateUser("buyer", 1, 10, 100, 0, "")
	n, _ := doPurchase(t, s, u.SecretKey, 5)
	if n != 5 {
		t.Fatalf("应购买5个，得到%d", n)
	}

	// 验证购买的 key: status='sold', user_id=买家ID
	all, _ := s.ListKeys("")
	soldCount := 0
	for _, k := range all {
		if k.UserID == u.ID {
			soldCount++
			if k.Status != "sold" {
				t.Errorf("购买的 key 应为 sold，key=%s 状态=%s", k.KeyValue, k.Status)
			}
		}
	}
	if soldCount != 5 {
		t.Errorf("应有5个 key 归属买家，得到%d", soldCount)
	}

	// 验证未购买的 key 仍为 active 且无所属
	for _, k := range all {
		if k.UserID != u.ID && k.UserID != "" {
			t.Errorf("未购买的 key 不应有所属，key=%s user_id=%s", k.KeyValue, k.UserID)
		}
		if k.UserID == "" && k.Status != "active" {
			t.Errorf("未购买的 key 应为 active，key=%s 状态=%s", k.KeyValue, k.Status)
		}
	}
}

func TestMyKeysShowsPurchasedKeysUntilPoolDies(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()

	u, _ := s.CreateUser("my-keys-user", 1, 10, 100, 0, "")
	n, purchased := doPurchase(t, s, u.SecretKey, 3)
	if n != 3 {
		t.Fatalf("应购买3个，得到%d", n)
	}

	getMyKeys := func(history bool) map[string]interface{} {
		t.Helper()
		url := "/api/my/keys"
		if history {
			url += "?history=1"
		}
		req := httptest.NewRequest("GET", url, nil)
		req.Header.Set("X-API-Key", u.SecretKey)
		w := httptest.NewRecorder()
		withAuth(s, hMyKeys(s))(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("获取我的 Key 失败: status=%d body=%s", w.Code, w.Body.String())
		}
		var resp map[string]interface{}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Purchased keys are stored as sold, but remain visible and usable while
	// their pool is alive.
	resp := getMyKeys(false)
	if got := int(resp["count"].(float64)); got != 3 {
		t.Fatalf("母号存活时默认应显示3个已购买 Key，得到%d", got)
	}
	if got := int(resp["active"].(float64)); got != 3 {
		t.Errorf("母号存活时应有3个可用 Key，得到%d", got)
	}
	for _, item := range resp["keys"].([]interface{}) {
		if status := item.(map[string]interface{})["status"]; status != "active" {
			t.Errorf("已购买 Key 对用户应显示为 active，得到%v", status)
		}
	}

	// Pool death changes sold keys to dead; they then disappear from the
	// default view and only appear when history is requested.
	for _, key := range purchased {
		s.DB().Exec("UPDATE api_keys SET status='dead' WHERE key_value=?", key)
	}
	resp = getMyKeys(false)
	if got := int(resp["count"].(float64)); got != 0 {
		t.Errorf("母号死亡后默认不应显示失效 Key，得到%d", got)
	}
	resp = getMyKeys(true)
	if got := int(resp["count"].(float64)); got != 3 {
		t.Fatalf("历史中应显示3个失效 Key，得到%d", got)
	}
	for _, item := range resp["keys"].([]interface{}) {
		if status := item.(map[string]interface{})["status"]; status != "dead" {
			t.Errorf("母号死亡后的 Key 应显示为 dead，得到%v", status)
		}
	}
}

func TestPurchasePartialNoError(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	// 只有 5 个 key
	for i := 0; i < 5; i++ {
		s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_%d", i)}})
	}

	u, _ := s.CreateUser("buyer", 1, 100, 100, 0, "")

	// 请求 30 个，只有 5 个 → 应返回 5，不报错
	handler := withAuth(s, hPurchase(s))
	body := `{"count":30,"client_order_id":"11111111111111111111111111111111"}`
	req := httptest.NewRequest("POST", "/api/my/purchase", strings.NewReader(body))
	req.Header.Set("X-API-Key", u.SecretKey)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler(w, req)

	if w.Code != 200 {
		t.Fatalf("请求30只有5不应报错，HTTP 状态=%d，body=%s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)

	purchased := int(resp["purchased"].(float64))
	if purchased != 5 {
		t.Errorf("应返回5个(有多少给多少)，得到%d", purchased)
	}

	remaining := int(resp["remaining"].(float64))
	if remaining != 95 {
		t.Errorf("剩余配额应为95，得到%d", remaining)
	}
}

func TestPurchaseOrderReplayIsIdempotent(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()
	u, _ := s.CreateUser("idempotent-buyer", 1, 10, 100, 0, "")
	orderID := "0123456789abcdef0123456789abcdef"

	purchase := func(count int, sentOrderID string) (int, map[string]interface{}) {
		t.Helper()
		body := fmt.Sprintf(`{"count":%d,"client_order_id":%q}`, count, sentOrderID)
		req := httptest.NewRequest("POST", "/api/my/purchase", strings.NewReader(body))
		req.Header.Set("X-API-Key", u.SecretKey)
		req.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
		w := httptest.NewRecorder()
		withAuth(s, hPurchase(s))(w, req)
		var resp map[string]interface{}
		json.Unmarshal(w.Body.Bytes(), &resp)
		return w.Code, resp
	}

	code1, first := purchase(4, strings.ToUpper(orderID))
	if code1 != http.StatusOK {
		t.Fatalf("首次提取失败: status=%d resp=%v", code1, first)
	}
	code2, replay := purchase(4, orderID)
	if code2 != http.StatusOK {
		t.Fatalf("重放订单失败: status=%d resp=%v", code2, replay)
	}
	if fmt.Sprint(first["keys"]) != fmt.Sprint(replay["keys"]) {
		t.Errorf("重放应返回相同 Key: first=%v replay=%v", first["keys"], replay["keys"])
	}
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", u.ID).Scan(&quota)
	if quota != 96 {
		t.Errorf("重放后余额只应扣一次，期望96，得到%d", quota)
	}
	var orderCount int
	s.DB().QueryRow("SELECT COUNT(*) FROM purchase_orders WHERE user_id=? AND client_order_id=?", u.ID, orderID).Scan(&orderCount)
	if orderCount != 1 {
		t.Errorf("相同订单应只有一条记录，得到%d", orderCount)
	}
	orders, err := s.ListPurchaseOrders()
	if err != nil || len(orders) != 1 {
		t.Fatalf("订单记录查询失败: orders=%v err=%v", orders, err)
	}
	// 直连对端 192.0.2.1 是公网地址，X-Forwarded-For 不可信，订单应记录真实对端 IP
	if orders[0].IP != "192.0.2.1" || orders[0].Requested != 4 || orders[0].Purchased != 4 || orders[0].UserName != u.Name {
		t.Errorf("订单记录不正确: %+v", orders[0])
	}

	code3, conflict := purchase(5, orderID)
	if code3 != http.StatusConflict {
		t.Errorf("相同订单号修改数量应返回409，得到%d resp=%v", code3, conflict)
	}
}

func TestPurchaseRequiresOrderID(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()
	u, _ := s.CreateUser("missing-order-buyer", 1, 10, 100, 0, "")
	req := httptest.NewRequest("POST", "/api/my/purchase", strings.NewReader(`{"count":1}`))
	req.Header.Set("X-API-Key", u.SecretKey)
	w := httptest.NewRecorder()
	withAuth(s, hPurchase(s))(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("未传订单号必须拒绝，status=%d body=%s", w.Code, w.Body.String())
	}
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", u.ID).Scan(&quota)
	if quota != 100 {
		t.Errorf("缺少订单号时不应扣费，余额应为100，得到%d", quota)
	}
}

// 复现用户报告：max_purchase=3 的用户请求 10 个，单母号只能出 3 个，
// 必须只按实际出库数量（3）扣费，绝不能按请求数量（10）扣。
func TestPurchaseChargesOnlyDeliveredCount(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")

	pool, _ := s.AddPool("AK_X", "SK_X", "us-east-1", "母号X")
	for i := 0; i < 10; i++ {
		s.ImportKeys("", pool, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_x_%d", i), Account: fmt.Sprintf("x%d", i)}})
	}
	// min=3, max_purchase=3, 余额=100, reserved=0
	u, _ := s.CreateUser("overbuy", 3, 3, 100, 0, "")

	code, resp := func() (int, map[string]interface{}) {
		body := fmt.Sprintf(`{"count":10,"client_order_id":%q}`, "0123456789abcdef0123456789abcdef")
		req := httptest.NewRequest("POST", "/api/my/purchase", strings.NewReader(body))
		req.Header.Set("X-API-Key", u.SecretKey)
		w := httptest.NewRecorder()
		withAuth(s, hPurchase(s))(w, req)
		var r map[string]interface{}
		json.Unmarshal(w.Body.Bytes(), &r)
		return w.Code, r
	}()
	if code != http.StatusOK {
		t.Fatalf("提取失败: status=%d resp=%v", code, resp)
	}
	if got := int(resp["purchased"].(float64)); got != 3 {
		t.Fatalf("单母号上限 3，应只出 3 个，实际 %d", got)
	}
	if got := int(resp["remaining"].(float64)); got != 97 {
		t.Errorf("只出 3 个就应只扣 3，余额应为 97，实际 %d（若为 90 则是按请求数 10 误扣）", got)
	}
	var quota, used int
	s.DB().QueryRow("SELECT max_quota,used_quota FROM users WHERE id=?", u.ID).Scan(&quota, &used)
	if quota != 97 || used != 3 {
		t.Errorf("库内余额/已用应为 97/3（按实际出库 3 计），实际 %d/%d", quota, used)
	}
}

func TestPurchaseAcceptsIdempotencyHeader(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()
	u, _ := s.CreateUser("header-order-buyer", 1, 10, 100, 0, "")
	orderID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/my/purchase", strings.NewReader(`{"count":2}`))
		req.Header.Set("X-API-Key", u.SecretKey)
		req.Header.Set("Idempotency-Key", orderID)
		w := httptest.NewRecorder()
		withAuth(s, hPurchase(s))(w, req)
		return w
	}
	if w := do(); w.Code != http.StatusOK {
		t.Fatalf("Idempotency-Key 首次请求失败: %d %s", w.Code, w.Body.String())
	}
	if w := do(); w.Code != http.StatusOK {
		t.Fatalf("Idempotency-Key 重试失败: %d %s", w.Code, w.Body.String())
	}
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", u.ID).Scan(&quota)
	if quota != 98 {
		t.Errorf("同一幂等键只应扣一次，余额应为98，得到%d", quota)
	}
}

func TestPurchaseRejectsInvalidClientOrderID(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()
	u, _ := s.CreateUser("invalid-order-buyer", 1, 10, 100, 0, "")

	for _, body := range []string{`{"count":1,"client_order_id":"not-32-hex"}`, `{"count":1,"client_order_id":"gggggggggggggggggggggggggggggggg"}`} {
		req := httptest.NewRequest("POST", "/api/my/purchase", strings.NewReader(body))
		req.Header.Set("X-API-Key", u.SecretKey)
		w := httptest.NewRecorder()
		withAuth(s, hPurchase(s))(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("无效订单号应返回400，body=%s status=%d", body, w.Code)
		}
	}
}

func TestMyPurchaseOrdersOnlyReturnsCurrentUser(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()
	u1, _ := s.CreateUser("order-owner-1", 1, 10, 100, 0, "")
	u2, _ := s.CreateUser("order-owner-2", 1, 10, 100, 0, "")
	doPurchase(t, s, u1.SecretKey, 2)
	doPurchase(t, s, u2.SecretKey, 3)

	req := httptest.NewRequest("GET", "/api/my/purchase-orders", nil)
	req.Header.Set("X-API-Key", u1.SecretKey)
	w := httptest.NewRecorder()
	withAuth(s, hMyPurchaseOrders(s))(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("查询我的订单失败: status=%d body=%s", w.Code, w.Body.String())
	}
	var orders []store.PurchaseOrder
	if err := json.Unmarshal(w.Body.Bytes(), &orders); err != nil {
		t.Fatal(err)
	}
	if len(orders) != 1 {
		t.Fatalf("用户应只能看到自己的1条订单，得到%d条", len(orders))
	}
	if orders[0].UserID != u1.ID || orders[0].Purchased != 2 {
		t.Errorf("返回了其他用户的订单: %+v", orders[0])
	}
}

func TestPurchaseThenGenerateNoBind(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	// 第一轮：导入 5 个 key
	for i := 0; i < 5; i++ {
		s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_r1_%d", i)}})
	}

	// 用户购买 3 个
	u, _ := s.CreateUser("buyer", 1, 100, 100, 0, "")
	n1, _ := doPurchase(t, s, u.SecretKey, 3)
	if n1 != 3 {
		t.Fatalf("第一轮应购买3个，得到%d", n1)
	}

	// 第二轮：模拟开号再导入 5 个（模拟 RunGenerate）
	for i := 0; i < 5; i++ {
		s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_r2_%d", i)}})
	}

	// 验证第二轮的 key 全部无所属、active
	all, _ := s.ListKeys("")
	r2Active := 0
	for _, k := range all {
		if strings.HasPrefix(k.KeyValue, "ksk_r2_") {
			if k.UserID != "" {
				t.Errorf("第二轮 key 不应有所属，key=%s user_id=%q", k.KeyValue, k.UserID)
			}
			if k.Status != "active" {
				t.Errorf("第二轮 key 应为 active，key=%s status=%s", k.KeyValue, k.Status)
			}
			r2Active++
		}
	}
	if r2Active != 5 {
		t.Errorf("第二轮应有5个 active key，得到%d", r2Active)
	}

	// 第二轮 key 可以被继续购买
	n2, _ := doPurchase(t, s, u.SecretKey, 7)
	if n2 != 7 {
		t.Errorf("第二轮应能再购买7个(2剩余+5新)，得到%d", n2)
	}
}

// ── 母号死亡扣预留配额测试 ──────────────────────────────────────

func TestDeductReservedQuotaOnPoolDeath(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	// 导入 10 个 key
	for i := 0; i < 10; i++ {
		s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_%d", i)}})
	}

	// 预留用户 reserved=5，未拉任何 key，初始配额100
	vip, _ := s.CreateUser("vip", 1, 100, 100, 5, "")

	// 模拟母号死亡
	c := checker.NewChecker(s)
	c.DeductReservedQuota(poolID)

	// vip 预留5，已拉0，应扣5 → 配额 100-5=95
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vip.ID).Scan(&quota)
	if quota != 95 {
		t.Errorf("母号死亡应扣配额5，max_quota 应为95，得到%d", quota)
	}
}

func TestDeductReservedQuotaPartialPulled(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	for i := 0; i < 10; i++ {
		s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_%d", i)}})
	}

	// 预留用户 reserved=5，初始配额100
	vip, _ := s.CreateUser("vip", 1, 100, 100, 5, "")

	// vip 先拉 3 个 → 配额 100-3=97
	n, _ := doPurchase(t, s, vip.SecretKey, 3)
	if n != 3 {
		t.Fatalf("应拉3个，得到%d", n)
	}

	var quotaBefore int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vip.ID).Scan(&quotaBefore)
	if quotaBefore != 97 {
		t.Fatalf("购买后 max_quota 应为97，得到%d", quotaBefore)
	}

	// 母号死亡，预留5-已拉3=未消费2，再扣2 → 配额 97-2=95
	c := checker.NewChecker(s)
	c.DeductReservedQuota(poolID)

	var quotaAfter int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vip.ID).Scan(&quotaAfter)
	if quotaAfter != 95 {
		t.Errorf("购买3+扣2=95，max_quota 应为95，得到%d", quotaAfter)
	}
}

func TestDeductReservedQuotaFullyPulled(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	for i := 0; i < 10; i++ {
		s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_%d", i)}})
	}

	// 预留用户 reserved=5，初始配额100
	vip, _ := s.CreateUser("vip", 1, 100, 100, 5, "")

	// vip 拉满 5 个 → 配额 100-5=95
	n, _ := doPurchase(t, s, vip.SecretKey, 5)
	if n != 5 {
		t.Fatalf("应拉5个，得到%d", n)
	}

	var quotaBefore int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vip.ID).Scan(&quotaBefore)

	// 母号死亡，预留5-已拉5=0，不扣
	c := checker.NewChecker(s)
	c.DeductReservedQuota(poolID)

	var quotaAfter int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vip.ID).Scan(&quotaAfter)
	if quotaAfter != quotaBefore {
		t.Errorf("已拉满不应再扣，max_quota 应保持%d，得到%d", quotaBefore, quotaAfter)
	}
}

func TestDeductReservedMultiUser(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")

	for i := 0; i < 20; i++ {
		s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("ksk_%d", i)}})
	}

	// 用户A reserved=5，不拉，配额100
	vipA, _ := s.CreateUser("vipA", 1, 100, 100, 5, "")
	// 用户B reserved=3，拉了2个 → 配额100-2=98
	vipB, _ := s.CreateUser("vipB", 1, 100, 100, 3, "")
	doPurchase(t, s, vipB.SecretKey, 2)
	// 散户 reserved=0，拉了4个 → 配额100-4=96
	casual, _ := s.CreateUser("casual", 1, 100, 100, 0, "")
	doPurchase(t, s, casual.SecretKey, 4)

	c := checker.NewChecker(s)
	c.DeductReservedQuota(poolID)

	// vipA: 预留5-已拉0=扣5 → 配额100-5=95
	var qA int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vipA.ID).Scan(&qA)
	if qA != 95 {
		t.Errorf("vipA 应扣5，max_quota 应为95，得到%d", qA)
	}

	// vipB: 购买扣2+死亡扣1=扣3 → 配额100-3=97
	var qB int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vipB.ID).Scan(&qB)
	if qB != 97 {
		t.Errorf("vipB 购买2+扣1=3，max_quota 应为97，得到%d", qB)
	}

	// casual: reserved=0 不扣，只有购买扣4 → 配额100-4=96
	var qC int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", casual.ID).Scan(&qC)
	if qC != 96 {
		t.Errorf("散户不应被额外扣，max_quota 应为96，得到%d", qC)
	}
}

func TestPurchaseUpdatesUsedQuotaAndActualRemaining(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()
	u, _ := s.CreateUser("used-quota-buyer", 1, 10, 100, 0, "")

	orderID := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	body := fmt.Sprintf(`{"count":4,"client_order_id":%q}`, orderID)
	req := httptest.NewRequest(http.MethodPost, "/api/my/purchase", strings.NewReader(body))
	req.Header.Set("X-API-Key", u.SecretKey)
	w := httptest.NewRecorder()
	withAuth(s, hPurchase(s))(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("提取失败: %d %s", w.Code, w.Body.String())
	}

	var remaining, used int
	if err := s.DB().QueryRow("SELECT max_quota,used_quota FROM users WHERE id=?", u.ID).Scan(&remaining, &used); err != nil {
		t.Fatal(err)
	}
	if remaining != 96 || used != 4 {
		t.Fatalf("余额/已用额度不正确: remaining=%d used=%d", remaining, used)
	}

	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if int(resp["remaining"].(float64)) != remaining {
		t.Fatalf("响应余额与数据库不一致: resp=%v db=%d", resp["remaining"], remaining)
	}
}

func TestPurchaseRejectsMismatchedIdempotencySources(t *testing.T) {
	s, _, _, _ := setupPurchaseTest(t)
	defer s.Close()
	u, _ := s.CreateUser("mismatched-order-buyer", 1, 10, 100, 0, "")

	req := httptest.NewRequest(http.MethodPost, "/api/my/purchase", strings.NewReader(
		`{"count":1,"client_order_id":"11111111111111111111111111111111"}`))
	req.Header.Set("X-API-Key", u.SecretKey)
	req.Header.Set("Idempotency-Key", "22222222222222222222222222222222")
	w := httptest.NewRecorder()
	withAuth(s, hPurchase(s))(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("请求体和请求头订单号不一致应拒绝: %d %s", w.Code, w.Body.String())
	}
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", u.ID).Scan(&quota)
	if quota != 100 {
		t.Fatalf("订单号冲突时不应扣费: %d", quota)
	}
}

func TestReservedSettlementIsIdempotent(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")
	vip, _ := s.CreateUser("settlement-vip", 1, 10, 100, 5, "")

	c := checker.NewChecker(s)
	c.DeductReservedQuota(poolID)
	c.DeductReservedQuota(poolID)

	var remaining, used, settlements, charged int
	if err := s.DB().QueryRow("SELECT max_quota,used_quota FROM users WHERE id=?", vip.ID).Scan(&remaining, &used); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow(`SELECT COUNT(*),COALESCE(SUM(charged_count),0)
		FROM reservation_settlements WHERE pool_id=? AND user_id=?`, poolID, vip.ID).Scan(&settlements, &charged); err != nil {
		t.Fatal(err)
	}
	if remaining != 95 || used != 5 || settlements != 1 || charged != 5 {
		t.Fatalf("重复结算保护失败: remaining=%d used=%d rows=%d charged=%d", remaining, used, settlements, charged)
	}
}

func TestReservedSettlementRecordsShortfallWithoutNegativeBalance(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK1", "SK1", "us-east-1", "pool1")
	vip, _ := s.CreateUser("shortfall-vip", 1, 10, 2, 5, "")

	checker.NewChecker(s).DeductReservedQuota(poolID)

	var remaining, used, charged, shortfall int
	if err := s.DB().QueryRow("SELECT max_quota,used_quota FROM users WHERE id=?", vip.ID).Scan(&remaining, &used); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow(`SELECT charged_count,shortfall_count FROM reservation_settlements
		WHERE pool_id=? AND user_id=?`, poolID, vip.ID).Scan(&charged, &shortfall); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 || used != 2 || charged != 2 || shortfall != 3 {
		t.Fatalf("余额不足结算不正确: remaining=%d used=%d charged=%d shortfall=%d", remaining, used, charged, shortfall)
	}
}

func TestImportKeysFreezesBirthSnapshot(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-BIRTH", "SK-BIRTH", "us-east-1", "birth")

	// 开号前就存在的预留用户，会在首次入库的同一事务里被冻结快照。
	early, _ := s.CreateUser("early-vip", 1, 10, 100, 4, "")
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "birth-1"}}); err != nil {
		t.Fatal(err)
	}
	var rc, settled int
	if err := s.DB().QueryRow(`SELECT reserved_count, settled FROM reservation_settlements
		WHERE pool_id=? AND user_id=?`, poolID, early.ID).Scan(&rc, &settled); err != nil {
		t.Fatalf("首次入库应冻结预留快照: %v", err)
	}
	if rc != 4 || settled != 0 {
		t.Fatalf("快照应为 reserved=4 且未结算，得到 rc=%d settled=%d", rc, settled)
	}

	// 首次入库之后才加入的预留用户，第二次入库不应再补快照（只在出生时冻结）。
	late, _ := s.CreateUser("late2-vip", 1, 10, 100, 5, "")
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "birth-2"}}); err != nil {
		t.Fatal(err)
	}
	var cnt int
	s.DB().QueryRow(`SELECT COUNT(*) FROM reservation_settlements WHERE pool_id=? AND user_id=?`, poolID, late.ID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("首次入库后才加入的用户不应被补快照，得到 %d 条", cnt)
	}
}

func TestDeleteUserRemovesPendingSnapshot(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-DEL", "SK-DEL", "us-east-1", "del")
	vip, _ := s.CreateUser("del-vip", 1, 10, 100, 3, "")
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "del-1"}}); err != nil {
		t.Fatal(err)
	}
	var before int
	s.DB().QueryRow(`SELECT COUNT(*) FROM reservation_settlements WHERE user_id=?`, vip.ID).Scan(&before)
	if before != 1 {
		t.Fatalf("应有1条出生快照，得到%d", before)
	}
	if err := s.DeleteUser(vip.ID); err != nil {
		t.Fatalf("仅有未结算快照的用户应可删除: %v", err)
	}
	var after int
	s.DB().QueryRow(`SELECT COUNT(*) FROM reservation_settlements WHERE user_id=?`, vip.ID).Scan(&after)
	if after != 0 {
		t.Fatalf("删除用户应在同一事务清除未结算快照，剩余%d 条孤儿", after)
	}
}

func TestPoolReservationsShowsOutstanding(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-RES", "SK-RES", "us-east-1", "res")

	// 两个预留用户须在首次入库前存在，才能被出生快照冻结。
	a, _ := s.CreateUser("res-a", 1, 10, 100, 5, "")
	b, _ := s.CreateUser("res-b", 1, 10, 100, 3, "")
	for i := 0; i < 20; i++ {
		if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("res-%d", i)}}); err != nil {
			t.Fatal(err)
		}
	}

	// A 提 2（还差 3），B 提满 3（还差 0）。
	if n, _ := doPurchase(t, s, a.SecretKey, 2); n != 2 {
		t.Fatalf("A 应提取2，得到%d", n)
	}
	if n, _ := doPurchase(t, s, b.SecretKey, 3); n != 3 {
		t.Fatalf("B 应提取3，得到%d", n)
	}

	list, err := s.PoolReservations(poolID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]store.ReservationStatus{}
	for _, r := range list {
		got[r.Name] = r
	}
	if got["res-a"].Reserved != 5 || got["res-a"].Pulled != 2 || got["res-a"].Outstanding != 3 {
		t.Fatalf("A 应为 预留5/已提2/未提3，得到 %+v", got["res-a"])
	}
	if got["res-b"].Reserved != 3 || got["res-b"].Pulled != 3 || got["res-b"].Outstanding != 0 {
		t.Fatalf("B 应为 预留3/已提3/未提0，得到 %+v", got["res-b"])
	}
}

// 复现线上现象：用户预留在母号出生后被清空，但该母号仍活着，冻结快照
// 让预留卡片继续把这个已无预留的用户算进"本轮未提取"。修复后卡片按实时
// users.reserved 封顶显示，清空预留的用户 outstanding 归 0（前端据此隐藏）。
func TestPoolReservationsHonorsLiveReserved(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK", "SK", "us-east-1", "P")

	u, _ := s.CreateUser("vip", 1, 5, 100, 2, "") // reserved=2，出生前存在
	for i := 0; i < 5; i++ {
		if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: fmt.Sprintf("k%d", i)}}); err != nil {
			t.Fatal(err)
		}
	}

	// 清空前：冻结快照 reserved_count=2、未提取，应显示 outstanding=2。
	list, _ := s.PoolReservations(poolID)
	if len(list) != 1 || list[0].Outstanding != 2 {
		t.Fatalf("清预留前应显示 outstanding=2，实际 %+v", list)
	}

	// 管理员把该用户预留清零。
	if _, err := s.DB().Exec("UPDATE users SET reserved=0 WHERE id=?", u.ID); err != nil {
		t.Fatal(err)
	}

	// 清空后：卡片按实时 reserved 封顶，该用户 outstanding 应为 0。
	list, _ = s.PoolReservations(poolID)
	for _, r := range list {
		if r.UserID == u.ID && r.Outstanding != 0 {
			t.Errorf("清空预留后该用户 outstanding 应为 0，实际 %+v", r)
		}
	}
}

func TestUpdateUserRejectsStaleQuota(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, _ := s.CreateUser("stale-admin-edit", 1, 10, 100, 0, "")

	if _, err := s.DB().Exec("UPDATE users SET max_quota=99 WHERE id=?", u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUser(u.ID, 1, 10, 120, 0, "", 100); !errors.Is(err, store.ErrUserQuotaChanged) {
		t.Fatalf("旧余额编辑应冲突，得到: %v", err)
	}
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", u.ID).Scan(&quota)
	if quota != 99 {
		t.Fatalf("冲突编辑不应覆盖余额，得到%d", quota)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestWebhookSupportsHTTPRedirectAndPreservesPOST(t *testing.T) {
	var calls int
	var firstBody, secondBody string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			b, _ := io.ReadAll(r.Body)
			if r.Method != http.MethodPost {
				t.Fatalf("重定向后必须保持 POST，得到 %s", r.Method)
			}
			if calls == 1 {
				firstBody = string(b)
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"http://93.184.216.34/final"}},
					Body:       io.NopCloser(strings.NewReader("redirect")),
					Request:    r,
				}, nil
			}
			secondBody = string(b)
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		}),
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}

	payload := webhook.Payload{Event: "test", EventID: "event-1", Message: "hello"}
	if err := webhook.Push(client, "http://93.184.216.34/start", payload); err != nil {
		t.Fatalf("HTTP webhook 重定向推送失败: %v", err)
	}
	if calls != 2 || firstBody == "" || firstBody != secondBody {
		t.Fatalf("重定向请求体未保持一致: calls=%d first=%q second=%q", calls, firstBody, secondBody)
	}
}

func TestDeleteKeyRejectsManuallySoldRecord(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, err := s.ImportKeys("", "", []store.APIKey{{KeyValue: "sold-key-must-remain"}}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.DB().QueryRow("SELECT id FROM api_keys WHERE key_value=?", "sold-key-must-remain").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE api_keys SET status='sold' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteKey(id); err == nil {
		t.Fatal("已手动出库的 Key 不应允许删除")
	}
	var count int
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE id=?", id).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("已出库记录被删除: count=%d", count)
	}
}

func TestMyKeysCreatedAtReturnsEarliestOwnedDatabaseTimeWithoutKeyInput(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	u1, err := s.CreateUser("created-at-u1", 1, 10, 10, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	u2, err := s.CreateUser("created-at-u2", 1, 10, 10, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	emptyUser, err := s.CreateUser("created-at-empty", 1, 10, 10, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKeys(u1.ID, "", []store.APIKey{{KeyValue: "u1-newer"}, {KeyValue: "u1-oldest"}, {KeyValue: "u1-dead"}, {KeyValue: "u1-malformed-time"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKeys(u2.ID, "", []store.APIKey{{KeyValue: "other-user-earlier"}}); err != nil {
		t.Fatal(err)
	}
	updates := []struct {
		key, createdAt, status string
	}{
		{"u1-newer", "2026-07-24 05:01:02", "active"},
		{"u1-oldest", "2026-07-20 04:48:10", "sold"},
		{"u1-dead", "2026-07-22 03:00:00", "dead"},
		{"u1-malformed-time", "not-a-time", "active"},
		{"other-user-earlier", "2026-01-01 00:00:00", "active"},
	}
	for _, update := range updates {
		if _, err := s.DB().Exec("UPDATE api_keys SET created_at=?,status=? WHERE key_value=?", update.createdAt, update.status, update.key); err != nil {
			t.Fatal(err)
		}
	}

	handler := withAuth(s, hMyKeysCreatedAt(s))
	req := httptest.NewRequest("GET", "/api/my/keys/created-at", strings.NewReader(`{"keys":["other-user-earlier"]}`))
	req.Header.Set("X-API-Key", u1.SecretKey)
	w := httptest.NewRecorder()
	handler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("查询失败: code=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		CreatedAt *string `json:"created_at"`
		KeyCount  int     `json:"key_count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.CreatedAt == nil || *resp.CreatedAt != "2026-07-20 04:48:10" || resp.KeyCount != 4 {
		t.Fatalf("必须返回当前用户全部历史 Key 中最早的数据库 created_at: %+v", resp)
	}
	if strings.Contains(w.Body.String(), "u1-oldest") || strings.Contains(w.Body.String(), "other-user-earlier") {
		t.Fatalf("响应不得返回任何 Key 内容: %s", w.Body.String())
	}

	emptyReq := httptest.NewRequest("GET", "/api/my/keys/created-at", nil)
	emptyReq.Header.Set("X-API-Key", emptyUser.SecretKey)
	emptyW := httptest.NewRecorder()
	handler(emptyW, emptyReq)
	if emptyW.Code != http.StatusOK {
		t.Fatalf("空账号查询失败: code=%d body=%s", emptyW.Code, emptyW.Body.String())
	}
	if err := json.Unmarshal(emptyW.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.CreatedAt != nil || resp.KeyCount != 0 {
		t.Fatalf("无 Key 账号应返回 null 和 0: %+v", resp)
	}
}

func TestQuickExportPreservesReservedInventory(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-EXPORT", "SK-EXPORT", "us-east-1", "export")
	if _, err := s.CreateUser("reserved-export-user", 1, 10, 10, 2, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "export-1"}, {KeyValue: "export-2"}, {KeyValue: "export-3"}}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/keys/quick-export", strings.NewReader(`{"count":3}`))
	req.Header.Set("X-API-Key", "admin-key")
	w := httptest.NewRecorder()
	withAuth(s, hQuickExport(s))(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("快速出库失败: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Count != 1 {
		t.Fatalf("库存3、预留2时只能快速出库1个，得到%d", resp.Count)
	}
	var active, sold int
	s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE pool_id=? AND status='active'", poolID).Scan(&active)
	s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE pool_id=? AND status='sold'", poolID).Scan(&sold)
	if active != 2 || sold != 1 {
		t.Fatalf("预留库存未保留: active=%d sold=%d", active, sold)
	}
}

func TestManualSoldRejectsReservedInventory(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-MANUAL", "SK-MANUAL", "us-east-1", "manual")
	if _, err := s.CreateUser("reserved-manual-user", 1, 10, 10, 2, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "manual-1"}, {KeyValue: "manual-2"}, {KeyValue: "manual-3"}}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.DB().Query("SELECT id FROM api_keys WHERE pool_id=? ORDER BY id LIMIT 2", poolID)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	rows.Close()
	body, _ := json.Marshal(map[string]interface{}{"ids": ids})
	req := httptest.NewRequest(http.MethodPost, "/api/keys/sold", strings.NewReader(string(body)))
	req.Header.Set("X-API-Key", "admin-key")
	w := httptest.NewRecorder()
	withAuth(s, hMarkSold(s))(w, req)
	if w.Code != http.StatusConflict {
		t.Fatalf("占用预留库存的手动出库应拒绝: %d %s", w.Code, w.Body.String())
	}
	var active int
	s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE pool_id=? AND status='active'", poolID).Scan(&active)
	if active != 3 {
		t.Fatalf("拒绝后必须完整回滚，active=%d", active)
	}
}

func TestDeliveredKeyManualDeadCheckPreservesOwnerAndMarksDead(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, _ := s.CreateUser("dead-owned-user", 1, 10, 10, 0, "")
	if _, err := s.ImportKeys(u.ID, "", []store.APIKey{{KeyValue: "owned-dead-key"}}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.DB().QueryRow("SELECT id FROM api_keys WHERE key_value='owned-dead-key'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE api_keys SET status='sold' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateKeyStatusKeepSold(id, "dead", "403"); err != nil {
		t.Fatal(err)
	}
	var owner, status string
	if err := s.DB().QueryRow("SELECT user_id,status FROM api_keys WHERE id=?", id).Scan(&owner, &status); err != nil {
		t.Fatal(err)
	}
	if owner != u.ID || status != "dead" {
		t.Fatalf("已交付 Key 死亡后所有权/状态错误: owner=%s status=%s", owner, status)
	}
}

func TestUpdateKeyStatusHandlesConcurrentSoldTransition(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u, err := s.CreateUser("concurrent-check-owner", 1, 10, 10, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKeys(u.ID, "", []store.APIKey{{KeyValue: "concurrent-sold-key"}}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.DB().QueryRow("SELECT id FROM api_keys WHERE key_value='concurrent-sold-key'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE api_keys SET status='sold' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateKeyStatus(id, "dead", "403"); err != nil {
		t.Fatal(err)
	}
	var owner, status string
	if err := s.DB().QueryRow("SELECT user_id,status FROM api_keys WHERE id=?", id).Scan(&owner, &status); err != nil {
		t.Fatal(err)
	}
	if owner != u.ID || status != "dead" {
		t.Fatalf("并发售出后的确认 403 必须保留所有权并标死: owner=%s status=%s", owner, status)
	}
}

func TestUpdateKeyStatusDoesNotTurnSoldBackIntoInventory(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.ImportKeys("", "", []store.APIKey{{KeyValue: "sold-stays-sold"}}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.DB().QueryRow("SELECT id FROM api_keys WHERE key_value='sold-stays-sold'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE api_keys SET status='sold',user_id='owner' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateKeyStatus(id, "active", "200"); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := s.DB().QueryRow("SELECT status FROM api_keys WHERE id=?", id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "sold" {
		t.Fatalf("成功检测不得把并发已售记录恢复成公共库存: %s", status)
	}
}

func TestUpdateKeyStatusDoesNotReviveKeyFromExhaustedPool(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	poolID, err := s.AddPool("AK-EXHAUSTED-CHECK", "SK-EXHAUSTED-CHECK", "us-east-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "exhausted-dead-key"}}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.DB().QueryRow("SELECT id FROM api_keys WHERE key_value='exhausted-dead-key'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE api_keys SET status='dead' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePoolStatus(poolID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateKeyStatus(id, "active", "late 200"); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := s.DB().QueryRow("SELECT status FROM api_keys WHERE id=?", id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "dead" {
		t.Fatalf("已耗尽母号的迟到成功响应不得复活库存: %s", status)
	}
}

func TestUpdateKeyStatusDoesNotReviveDuplicate(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.ImportKeys("", "", []store.APIKey{{KeyValue: "quarantined-key"}}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.DB().QueryRow("SELECT id FROM api_keys WHERE key_value='quarantined-key'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE api_keys SET status='duplicate' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateKeyStatus(id, "active", "temporary success"); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := s.DB().QueryRow("SELECT status FROM api_keys WHERE id=?", id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "duplicate" {
		t.Fatalf("隔离记录不得被检测链路恢复为库存: %s", status)
	}
}

func TestValidateSettingValueBoundsAndNormalization(t *testing.T) {
	tests := []struct {
		key, value, want string
		valid            bool
	}{
		{"check_interval", " 30 ", "30", true},
		{"check_interval", "0", "", false},
		{"auto_generate_count", "1001", "", false},
		{"apikey_workers", "100", "100", true},
		{"auto_check", "1", "true", true},
		{"auto_generate", "FALSE", "false", true},
		{"subscription_tier", "60", "", false},
		{"default_region", "us-east-1", "us-east-1", true},
		{"proxy_port", "65536", "", false},
		{"proxy_host", "http://127.0.0.1", "", false},
		{"auto_generate_pause", "", "", true},
		{"auto_generate_pause", " 23:00-07:00 ", "23:00-07:00", true},
		{"auto_generate_pause", "01:30-08:45", "01:30-08:45", true},
		{"auto_generate_pause", "08:00-08:00", "", false},
		{"auto_generate_pause", "8点-9点", "", false},
		{"auto_generate_pause", "24:00-01:00", "", false},
		{"auto_generate_pause", "23:60-01:00", "", false},
		{"unknown_setting", "x", "", false},
	}
	for _, tc := range tests {
		got, err := validateSettingValue(tc.key, tc.value)
		if tc.valid && err != nil {
			t.Fatalf("%s=%q 应有效: %v", tc.key, tc.value, err)
		}
		if !tc.valid && err == nil {
			t.Fatalf("%s=%q 应被拒绝，实际=%q", tc.key, tc.value, got)
		}
		if tc.valid && got != tc.want {
			t.Fatalf("%s=%q 规范化结果错误: got=%q want=%q", tc.key, tc.value, got, tc.want)
		}
	}
}

func TestClientIPOnlyTrustsForwardedHeadersFromPrivateProxy(t *testing.T) {
	publicReq := httptest.NewRequest(http.MethodGet, "/", nil)
	publicReq.RemoteAddr = "203.0.113.7:4567"
	publicReq.Header.Set("X-Forwarded-For", "198.51.100.9")
	if got := clientIP(publicReq); got != "203.0.113.7" {
		t.Fatalf("公网直连不得伪造审计 IP: %s", got)
	}

	proxyReq := httptest.NewRequest(http.MethodGet, "/", nil)
	proxyReq.RemoteAddr = "127.0.0.1:4567"
	proxyReq.Header.Set("X-Forwarded-For", "198.51.100.9, 127.0.0.1")
	if got := clientIP(proxyReq); got != "198.51.100.9" {
		t.Fatalf("受信反代应记录首个合法转发 IP: %s", got)
	}

	invalidReq := httptest.NewRequest(http.MethodGet, "/", nil)
	invalidReq.RemoteAddr = "127.0.0.1:4567"
	invalidReq.Header.Set("X-Forwarded-For", "not-an-ip")
	if got := clientIP(invalidReq); got != "127.0.0.1" {
		t.Fatalf("无效转发头应回退到直接连接地址: %s", got)
	}
}

func TestAuthenticationDatabaseFailureReturnsServerError(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("X-API-Key", "any-key")
	rr := httptest.NewRecorder()
	withAuth(s, func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("数据库故障时不应进入受保护处理器")
	})(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("数据库故障不应伪装成无效密钥: got=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestSecurityHeadersRestrictExternalResources(t *testing.T) {
	h := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	csp := rr.Header().Get("Content-Security-Policy")
	for _, required := range []string{"default-src 'self'", "connect-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, required) {
			t.Fatalf("CSP 缺少 %q: %s", required, csp)
		}
	}
	if got := rr.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("API 响应必须禁止缓存: %q", got)
	}
}

func TestLegacyDatabaseWithoutAPIKeyCreatedAtKeepsUnknownHistoryAndTimestampsNewRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-created-at.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE api_keys (
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL DEFAULT '',
		pool_id TEXT DEFAULT '',
		key_value TEXT NOT NULL,
		issuer_url TEXT DEFAULT '',
		account TEXT DEFAULT '',
		password TEXT DEFAULT '',
		status TEXT DEFAULT 'active',
		last_checked TEXT DEFAULT '',
		error_msg TEXT DEFAULT ''
	);
	INSERT INTO api_keys(id,user_id,key_value) VALUES('legacy-row','legacy-user','legacy-key');`)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := store.NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	createdAt, count, err := s.FirstKeyCreatedAt("legacy-user")
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || createdAt != nil {
		t.Fatalf("不能为无法确认时间的历史行伪造入库时间: count=%d createdAt=%v", count, createdAt)
	}

	if _, err := s.ImportKeys("new-user", "", []store.APIKey{{KeyValue: "new-key-after-migration"}}); err != nil {
		t.Fatal(err)
	}
	createdAt, count, err = s.FirstKeyCreatedAt("new-user")
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || createdAt == nil || strings.TrimSpace(*createdAt) == "" {
		t.Fatalf("迁移后的新 Key 必须记录真实数据库插入时间: count=%d createdAt=%v", count, createdAt)
	}
}

func TestManualRevokeRejectsKeysItCannotKillRemotely(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	um := usage.NewMonitor(s)
	if _, err := s.DB().Exec(`INSERT INTO api_keys (id,user_id,key_value,session_cookie,status)
		VALUES ('no-sess','','kv-a','','active'),('gone-remote','','kv-b','sess-b','revoked'),('rotating','u1','kv-c','sess-c','sold')`); err != nil {
		t.Fatal(err)
	}
	um.MarkRotating("rotating")

	call := func(id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/keys/revoke/"+id, nil)
		req.SetPathValue("id", id)
		req.Header.Set("X-API-Key", "admin-key")
		w := httptest.NewRecorder()
		withAuth(s, hRevokeKey(s, um))(w, req)
		return w
	}

	cases := []struct {
		id   string
		want int
		why  string
	}{
		{"no-sess", http.StatusBadRequest, "导入的 Key 没有 session，无法发起远端吊销"},
		{"gone-remote", http.StatusConflict, "已吊销的 Key 不应重复吊销"},
		{"rotating", http.StatusConflict, "正在自动轮换的 Key 不应并发吊销"},
		{"missing", http.StatusNotFound, "不存在的 Key 应返回 404"},
	}
	for _, c := range cases {
		if w := call(c.id); w.Code != c.want {
			t.Errorf("%s: 期望 %d，实际 %d %s", c.why, c.want, w.Code, w.Body.String())
		}
	}

	// 任何一次被拒绝的吊销都不能留下状态改动。
	rows, err := s.DB().Query("SELECT id,status FROM api_keys ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var id, status string
		if err := rows.Scan(&id, &status); err != nil {
			t.Fatal(err)
		}
		got[id] = status
	}
	want := map[string]string{"no-sess": "active", "gone-remote": "revoked", "rotating": "sold"}
	for id, st := range want {
		if got[id] != st {
			t.Errorf("被拒绝的吊销改动了状态: %s = %s，应为 %s", id, got[id], st)
		}
	}
}
