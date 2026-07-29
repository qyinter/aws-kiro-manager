package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"kiro-manager/internal/store"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func setupRedeemTest(t *testing.T) (*store.Store, *store.User) {
	t.Helper()
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.EnsureAdmin("admin-key"); err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser("alice", 1, 10, 20, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	return s, u
}

func createCodes(t *testing.T, s *store.Store, count, quota int, note string) map[string]interface{} {
	t.Helper()
	body := fmt.Sprintf(`{"count":%d,"quota":%d,"note":%q}`, count, quota, note)
	req := httptest.NewRequest("POST", "/api/redeem-codes", strings.NewReader(body))
	req.Header.Set("X-API-Key", "admin-key")
	w := httptest.NewRecorder()
	withAuth(s, hCreateRedeemCodes(s))(w, req)
	if w.Code != 200 {
		t.Fatalf("创建兑换码失败: %d %s", w.Code, w.Body.String())
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func doRedeem(t *testing.T, s *store.Store, userKey, code string) (int, map[string]interface{}) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/my/redeem", strings.NewReader(fmt.Sprintf(`{"code":%q}`, code)))
	req.Header.Set("X-API-Key", userKey)
	w := httptest.NewRecorder()
	withAuth(s, hRedeem(s))(w, req)
	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	return w.Code, resp
}

// 主流程：管理员创建 N 张 X 额度的码 → 用户兑换 → 余额增加，码变为已使用。
func TestRedeemCreateAndUse(t *testing.T) {
	s, u := setupRedeemTest(t)

	resp := createCodes(t, s, 3, 50, "测试批次")
	if int(resp["count"].(float64)) != 3 || int(resp["quota"].(float64)) != 50 {
		t.Fatalf("创建结果不符: %v", resp)
	}
	if int(resp["total_quota"].(float64)) != 150 {
		t.Errorf("合计额度应为 150，实际 %v", resp["total_quota"])
	}
	if resp["created_name"] != "admin" {
		t.Errorf("应记录创建人 admin，实际 %v", resp["created_name"])
	}

	list, err := s.ListRedeemCodes("", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("应有 3 张码，实际 %d", len(list))
	}
	for _, c := range list {
		if c.CreatedByName != "admin" || c.CreatedBy == "" {
			t.Errorf("每张码都应记录创建人，实际 name=%q id=%q", c.CreatedByName, c.CreatedBy)
		}
		if c.Status != "unused" {
			t.Errorf("新码应为未使用，实际 %s", c.Status)
		}
	}

	code := list[0].Code
	status, r := doRedeem(t, s, u.SecretKey, code)
	if status != 200 {
		t.Fatalf("兑换应成功，实际 %d %v", status, r)
	}
	if int(r["quota"].(float64)) != 50 || int(r["previous_quota"].(float64)) != 20 || int(r["balance"].(float64)) != 70 {
		t.Fatalf("余额应为 20 → 70，实际 %v", r)
	}

	after, err := s.AuthByKey(u.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if after.MaxQuota != 70 {
		t.Errorf("库里余额应为 70，实际 %d", after.MaxQuota)
	}

	used, err := s.ListRedeemCodes("used", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(used) != 1 || used[0].UsedByName != "alice" || used[0].UsedAt == "" {
		t.Errorf("应有 1 张已使用且记录使用人与时间，实际 %+v", used)
	}
}

// 一张码的额度只能进账一次。本人重复提交走幂等重放（200 + replayed），
// 换成别人提交则是 409——两条路径都不能让余额再涨。
func TestRedeemCreditsQuotaOnlyOnce(t *testing.T) {
	s, u := setupRedeemTest(t)
	stranger, err := s.CreateUser("mallory", 1, 10, 0, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	resp := createCodes(t, s, 1, 30, "")
	code := resp["codes"].([]interface{})[0].(map[string]interface{})["code"].(string)

	if status, _ := doRedeem(t, s, u.SecretKey, code); status != 200 {
		t.Fatalf("首次兑换应成功，实际 %d", status)
	}
	status, again := doRedeem(t, s, u.SecretKey, code)
	if status != 200 || again["replayed"] != true {
		t.Fatalf("本人重复提交应幂等返回 200 且带 replayed，实际 %d %v", status, again)
	}
	if status, _ := doRedeem(t, s, stranger.SecretKey, code); status != 409 {
		t.Fatalf("他人提交已被使用的码应返回 409，实际 %d", status)
	}

	after, _ := s.AuthByKey(u.SecretKey)
	if after.MaxQuota != 50 {
		t.Errorf("余额只应加一次 (20+30)，实际 %d", after.MaxQuota)
	}
	if other, _ := s.AuthByKey(stranger.SecretKey); other.MaxQuota != 0 {
		t.Errorf("他人余额不应变化，实际 %d", other.MaxQuota)
	}
}

// 用户粘贴时大小写、空格、缺连字符都应被规整成入库形态。
func TestRedeemCodeNormalization(t *testing.T) {
	s, u := setupRedeemTest(t)
	resp := createCodes(t, s, 1, 10, "")
	code := resp["codes"].([]interface{})[0].(map[string]interface{})["code"].(string)

	messy := "  " + strings.ToLower(strings.ReplaceAll(code, "-", "")) + "  "
	if got := store.NormalizeRedeemCode(messy); got != code {
		t.Fatalf("规整后应还原为 %s，实际 %s", code, got)
	}
	if status, _ := doRedeem(t, s, u.SecretKey, messy); status != 200 {
		t.Errorf("整段粘贴的兑换码应能兑换成功，实际 %d", status)
	}
	if store.NormalizeRedeemCode("KM-ABC") != "" {
		t.Error("长度不足的码应判为格式非法")
	}
}

func TestRedeemUnknownCode(t *testing.T) {
	s, u := setupRedeemTest(t)
	if status, _ := doRedeem(t, s, u.SecretKey, "KM-ABCDE-FGHJK-LMNPQ"); status != 404 {
		t.Errorf("不存在的码应返回 404，实际 %d", status)
	}
	if status, _ := doRedeem(t, s, u.SecretKey, "不是兑换码"); status != 400 {
		t.Errorf("格式非法应返回 400，实际 %d", status)
	}
}

// 已使用的码是账目凭证，只能删未使用的。
func TestRedeemDeleteOnlyUnused(t *testing.T) {
	s, u := setupRedeemTest(t)
	resp := createCodes(t, s, 2, 10, "")
	list, _ := s.ListRedeemCodes("", "", 0)

	if _, err := s.DeleteRedeemCode(list[0].ID); err != nil {
		t.Fatalf("未使用的码应可删除: %v", err)
	}
	code := list[1].Code
	if status, _ := doRedeem(t, s, u.SecretKey, code); status != 200 {
		t.Fatal("兑换应成功")
	}
	if _, err := s.DeleteRedeemCode(list[1].ID); err != store.ErrRedeemCodeUsed {
		t.Errorf("已使用的码不应可删除，实际 err=%v", err)
	}
	if _, err := s.DeleteRedeemCode("不存在的id"); err != store.ErrRedeemCodeNotFound {
		t.Errorf("不存在的码应返回 NotFound，实际 %v", err)
	}
	_ = resp
}

// 创建、兑换都必须留下系统操作日志，且日志里写明是谁创建、谁使用。
func TestRedeemWritesSysLog(t *testing.T) {
	s, u := setupRedeemTest(t)
	resp := createCodes(t, s, 2, 25, "活动")
	code := resp["codes"].([]interface{})[0].(map[string]interface{})["code"].(string)
	if status, _ := doRedeem(t, s, u.SecretKey, code); status != 200 {
		t.Fatal("兑换应成功")
	}

	logs, err := s.ListSysLogs()
	if err != nil {
		t.Fatal(err)
	}
	var createLog, redeemLog string
	for _, l := range logs {
		if strings.Contains(l.Action, "创建兑换码") {
			createLog = l.Action
		}
		if strings.Contains(l.Action, "兑换") && strings.Contains(l.Action, "充值") {
			redeemLog = l.Action
		}
	}
	if createLog == "" {
		t.Fatal("创建兑换码必须写系统日志")
	}
	for _, want := range []string{"2 张", "每张 25 额度", "创建人 admin"} {
		if !strings.Contains(createLog, want) {
			t.Errorf("创建日志缺少 %q: %s", want, createLog)
		}
	}
	if redeemLog == "" {
		t.Fatal("兑换必须写系统日志")
	}
	for _, want := range []string{"alice", code, "25 额度", "20 → 45", "由 admin 创建"} {
		if !strings.Contains(redeemLog, want) {
			t.Errorf("兑换日志缺少 %q: %s", want, redeemLog)
		}
	}
}

// 兑换码的四个管理接口（查、建、删、批量删）必须管理员才能调用：
// 无密钥 401、密钥无效 401、普通用户 403，且一次也不能改到数据。
// 这里穷举「接口 × 调用方」而不是抽查，新增管理接口时照着补一行即可。
func TestRedeemAdminEndpointsRequireAdmin(t *testing.T) {
	s, u := setupRedeemTest(t)
	seed := createCodes(t, s, 2, 10, "权限用例")
	codeID := seed["codes"].([]interface{})[0].(map[string]interface{})["id"].(string)
	before, err := s.ListRedeemCodes("", "", 0)
	if err != nil {
		t.Fatal(err)
	}

	endpoints := []struct {
		name, method, path, body string
		handler                  http.HandlerFunc
	}{
		{"查看列表", "GET", "/api/redeem-codes", "", hListRedeemCodes(s)},
		{"创建兑换码", "POST", "/api/redeem-codes", `{"count":1,"quota":10}`, hCreateRedeemCodes(s)},
		{"删除单张", "DELETE", "/api/redeem-codes/" + codeID, "", hDeleteRedeemCode(s)},
		{"批量删除", "POST", "/api/redeem-codes/delete", `{"ids":["` + codeID + `"]}`, hBatchDeleteRedeemCodes(s)},
	}
	callers := []struct {
		name, key string
		want      int
	}{
		{"未带密钥", "", 401},
		{"密钥无效", "不存在的密钥", 401},
		{"普通用户", u.SecretKey, 403},
	}

	for _, ep := range endpoints {
		for _, caller := range callers {
			var body io.Reader
			if ep.body != "" {
				body = strings.NewReader(ep.body)
			}
			req := httptest.NewRequest(ep.method, ep.path, body)
			if caller.key != "" {
				req.Header.Set("X-API-Key", caller.key)
			}
			// 客户端自带 X-Admin 也不该生效：withAuth 会用库里查到的身份覆写它。
			req.Header.Set("X-Admin", "true")
			req.SetPathValue("id", codeID)
			w := httptest.NewRecorder()
			withAuth(s, ep.handler)(w, req)
			if w.Code != caller.want {
				t.Errorf("%s + %s 应返回 %d，实际 %d：%s", caller.name, ep.name, caller.want, w.Code, w.Body.String())
			}
		}
	}

	after, err := s.ListRedeemCodes("", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("被拒绝的请求不应改动任何兑换码：调用前 %d 张，调用后 %d 张", len(before), len(after))
	}
}

// 兑换本身是用户自助功能：管理员余额不受限，兑换对其无意义，直接拒绝。
func TestRedeemIsUserFacingOnly(t *testing.T) {
	s, _ := setupRedeemTest(t)
	resp := createCodes(t, s, 1, 10, "")
	code := resp["codes"].([]interface{})[0].(map[string]interface{})["code"].(string)

	if status, _ := doRedeem(t, s, "admin-key", code); status != 400 {
		t.Errorf("管理员兑换应被拒绝，实际 %d", status)
	}
	list, _ := s.ListRedeemCodes("", "", 0)
	if list[0].Status != "unused" {
		t.Error("被拒绝的兑换不应核销掉这张码")
	}
}

// 张数和额度都必须落在允许区间内。
func TestRedeemCreateValidation(t *testing.T) {
	s, _ := setupRedeemTest(t)
	for _, tc := range []struct{ name, body string }{
		{"零张", `{"count":0,"quota":10}`},
		{"超量", fmt.Sprintf(`{"count":%d,"quota":10}`, store.MaxRedeemBatch+1)},
		{"零额度", `{"count":1,"quota":0}`},
		{"额度超限", fmt.Sprintf(`{"count":1,"quota":%d}`, store.MaxRedeemQuota+1)},
	} {
		req := httptest.NewRequest("POST", "/api/redeem-codes", strings.NewReader(tc.body))
		req.Header.Set("X-API-Key", "admin-key")
		w := httptest.NewRecorder()
		withAuth(s, hCreateRedeemCodes(s))(w, req)
		if w.Code != 400 {
			t.Errorf("%s 应返回 400，实际 %d", tc.name, w.Code)
		}
	}
}

// 每张码都必须唯一，批量生成不能撞码。
func TestRedeemCodesUnique(t *testing.T) {
	s, _ := setupRedeemTest(t)
	createCodes(t, s, 200, 1, "")
	list, err := s.ListRedeemCodes("", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 200 {
		t.Fatalf("应有 200 张码，实际 %d", len(list))
	}
	seen := map[string]bool{}
	for _, c := range list {
		if seen[c.Code] {
			t.Fatalf("兑换码重复: %s", c.Code)
		}
		seen[c.Code] = true
	}
}

func batchDelete(t *testing.T, s *store.Store, apiKey string, ids []string) (int, map[string]interface{}) {
	t.Helper()
	body, _ := json.Marshal(map[string]interface{}{"ids": ids})
	req := httptest.NewRequest("POST", "/api/redeem-codes/delete", bytes.NewReader(body))
	req.Header.Set("X-API-Key", apiKey)
	w := httptest.NewRecorder()
	withAuth(s, hBatchDeleteRedeemCodes(s))(w, req)
	var resp map[string]interface{}
	json.Unmarshal(w.Body.Bytes(), &resp)
	return w.Code, resp
}

// 勾一批直接删：未使用的删掉，已兑换的和已消失的只跳过并计数，不让整批失败。
func TestRedeemBatchDeleteSkipsUsedAndMissing(t *testing.T) {
	s, u := setupRedeemTest(t)
	createCodes(t, s, 4, 25, "批量删除")
	list, err := s.ListRedeemCodes("", "", 0)
	if err != nil {
		t.Fatal(err)
	}

	// 先兑换其中一张，它应当被跳过而不是被删。
	if status, _ := doRedeem(t, s, u.SecretKey, list[0].Code); status != 200 {
		t.Fatal("兑换应成功")
	}

	ids := []string{list[0].ID, list[1].ID, list[2].ID, "不存在的id", list[1].ID}
	status, resp := batchDelete(t, s, "admin-key", ids)
	if status != 200 {
		t.Fatalf("批量删除应成功，实际 %d %v", status, resp)
	}
	if got := len(resp["deleted"].([]interface{})); got != 2 {
		t.Errorf("应删除 2 张（重复 id 只算一次），实际 %d", got)
	}
	if resp["quota"].(float64) != 50 {
		t.Errorf("释放额度应为 50，实际 %v", resp["quota"])
	}
	if resp["skipped_used"].(float64) != 1 || resp["skipped_gone"].(float64) != 1 {
		t.Errorf("应跳过已使用 1 张、已不存在 1 张，实际 %v/%v", resp["skipped_used"], resp["skipped_gone"])
	}

	remain, err := s.ListRedeemCodes("", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(remain) != 2 {
		t.Fatalf("应剩下 2 张（1 张已兑换 + 1 张未删），实际 %d", len(remain))
	}
	var usedLeft, unusedLeft int
	for _, c := range remain {
		if c.Status == "used" {
			usedLeft++
		} else {
			unusedLeft++
		}
	}
	if usedLeft != 1 || unusedLeft != 1 {
		t.Errorf("已兑换的码必须留作凭证，实际 used=%d unused=%d", usedLeft, unusedLeft)
	}

	logs, err := s.ListSysLogs()
	if err != nil {
		t.Fatal(err)
	}
	var batchLog string
	for _, l := range logs {
		if strings.Contains(l.Action, "批量删除未使用兑换码") {
			batchLog = l.Action
		}
	}
	if batchLog == "" {
		t.Fatal("批量删除必须写系统日志")
	}
	for _, want := range []string{"2 张", "共 50 额度", "跳过已使用 1 张", list[1].Code} {
		if !strings.Contains(batchLog, want) {
			t.Errorf("批量删除日志缺少 %q: %s", want, batchLog)
		}
	}
}

// 一张都删不掉时返回 409，避免前端把「全被跳过」显示成删除成功。
func TestRedeemBatchDeleteRejectsWhenNothingDeletable(t *testing.T) {
	s, u := setupRedeemTest(t)
	createCodes(t, s, 1, 10, "")
	list, _ := s.ListRedeemCodes("", "", 0)
	if status, _ := doRedeem(t, s, u.SecretKey, list[0].Code); status != 200 {
		t.Fatal("兑换应成功")
	}
	if status, _ := batchDelete(t, s, "admin-key", []string{list[0].ID, "不存在"}); status != 409 {
		t.Errorf("全部不可删时应返回 409，实际 %d", status)
	}
}

func TestRedeemBatchDeleteValidation(t *testing.T) {
	s, u := setupRedeemTest(t)
	createCodes(t, s, 1, 10, "")
	list, _ := s.ListRedeemCodes("", "", 0)

	if status, _ := batchDelete(t, s, "admin-key", []string{}); status != 400 {
		t.Errorf("空 ids 应返回 400，实际 %d", status)
	}
	tooMany := make([]string, store.RedeemListLimit+1)
	for i := range tooMany {
		tooMany[i] = "x"
	}
	if status, _ := batchDelete(t, s, "admin-key", tooMany); status != 400 {
		t.Errorf("超过上限应返回 400，实际 %d", status)
	}
	if status, _ := batchDelete(t, s, u.SecretKey, []string{list[0].ID}); status != 403 {
		t.Errorf("普通用户批量删除应返回 403，实际 %d", status)
	}
	if remain, _ := s.ListRedeemCodes("", "", 0); len(remain) != 1 {
		t.Errorf("校验失败的请求不应删除任何码，剩余 %d", len(remain))
	}
}

// 100 并发抢同一张码：必须恰好一次核销、一次加额度，其余请求要么幂等重放
// （同一个人重复提交），要么被拒（别人抢输了）。这是兑换码不能被重复使用的
// 底线，直接压 HTTP handler，覆盖分片锁 + 数据库条件更新两层保护。
func TestRedeemConcurrentSingleUseOnly(t *testing.T) {
	s, u := setupRedeemTest(t)
	resp := createCodes(t, s, 1, 100, "并发用例")
	code := resp["codes"].([]interface{})[0].(map[string]interface{})["code"].(string)

	const attempts = 100
	var wg sync.WaitGroup
	var fresh, replayed, conflict, other int64
	start := make(chan struct{})

	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start // 让所有 goroutine 尽量同时冲进来
			req := httptest.NewRequest("POST", "/api/my/redeem", strings.NewReader(fmt.Sprintf(`{"code":%q}`, code)))
			req.Header.Set("X-API-Key", u.SecretKey)
			w := httptest.NewRecorder()
			withAuth(s, hRedeem(s))(w, req)

			switch w.Code {
			case 200:
				var r map[string]interface{}
				if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
					atomic.AddInt64(&other, 1)
					return
				}
				if r["replayed"] == true {
					atomic.AddInt64(&replayed, 1)
				} else {
					atomic.AddInt64(&fresh, 1)
				}
			case 409:
				atomic.AddInt64(&conflict, 1)
			default:
				atomic.AddInt64(&other, 1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if fresh != 1 {
		t.Fatalf("100 并发下只能有 1 次真正的核销，实际 %d 次（重放 %d，冲突 %d，其他 %d）",
			fresh, replayed, conflict, other)
	}
	if other != 0 {
		t.Errorf("不应出现 200/409 之外的响应，实际 %d 个", other)
	}
	if fresh+replayed+conflict+other != attempts {
		t.Errorf("响应总数应为 %d，实际 %d", attempts, fresh+replayed+conflict+other)
	}

	// 余额只能涨一次：20 + 100。
	after, err := s.AuthByKey(u.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if after.MaxQuota != 120 {
		t.Fatalf("余额只应加一次 (20+100)，实际 %d —— 说明并发下被重复兑换了", after.MaxQuota)
	}

	// 码只应被核销一次，使用人固定。
	used, err := s.ListRedeemCodes("used", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(used) != 1 || used[0].UsedByName != "alice" {
		t.Fatalf("应恰好 1 张已使用且归属 alice，实际 %+v", used)
	}

	// 操作日志同样只留一条，重放不再补记，避免重试风暴刷屏。
	logs, err := s.ListSysLogs()
	if err != nil {
		t.Fatal(err)
	}
	var redeemLogs int
	for _, l := range logs {
		if strings.Contains(l.Action, "充值") {
			redeemLogs++
		}
	}
	if redeemLogs != 1 {
		t.Errorf("兑换日志应只有 1 条，实际 %d 条", redeemLogs)
	}
}

// 同一个人重复提交是幂等的：返回首次结果且余额不变；换个人来则是 409。
func TestRedeemReplayIsIdempotentPerUser(t *testing.T) {
	s, u := setupRedeemTest(t)
	other, err := s.CreateUser("bob", 1, 10, 5, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	resp := createCodes(t, s, 1, 30, "")
	code := resp["codes"].([]interface{})[0].(map[string]interface{})["code"].(string)

	status, first := doRedeem(t, s, u.SecretKey, code)
	if status != 200 || first["replayed"] == true {
		t.Fatalf("首次兑换应是真正的核销，实际 %d %v", status, first)
	}

	status, again := doRedeem(t, s, u.SecretKey, code)
	if status != 200 {
		t.Fatalf("本人重复提交应幂等返回 200，实际 %d %v", status, again)
	}
	if again["replayed"] != true {
		t.Error("重复提交应带 replayed 标记")
	}
	if again["quota"] != first["quota"] || again["balance"] != first["balance"] {
		t.Errorf("重放应回放首次结果，首次 %v 重放 %v", first, again)
	}
	if again["previous_quota"] != again["balance"] {
		t.Error("重放没有改动余额，previous_quota 应等于 balance")
	}
	if after, _ := s.AuthByKey(u.SecretKey); after.MaxQuota != 50 {
		t.Errorf("重放不应再加额度，余额应为 50，实际 %d", after.MaxQuota)
	}

	// 别人拿同一张码来兑换，必须失败且余额不变。
	if status, _ := doRedeem(t, s, other.SecretKey, code); status != 409 {
		t.Errorf("他人兑换已被使用的码应返回 409，实际 %d", status)
	}
	if bob, _ := s.AuthByKey(other.SecretKey); bob.MaxQuota != 5 {
		t.Errorf("他人余额不应变化，实际 %d", bob.MaxQuota)
	}
}
