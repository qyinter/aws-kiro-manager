package usage

import (
	"database/sql"
	"errors"
	"kiro-manager/internal/store"
	"math"
	"testing"
	"time"
)

func approxEqual(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

// 构造一个以 base 为起点、每分钟一个采样的窗口。
func buildWindow(base time.Time, used ...float64) *keyUsageWindow {
	w := &keyUsageWindow{}
	for i, u := range used {
		w.append(usageSample{at: base.Add(time.Duration(i) * time.Minute), used: u})
	}
	return w
}

func TestWindowStatsPeakAndAvg(t *testing.T) {
	base := time.Date(2026, 7, 24, 10, 0, 0, 0, time.UTC)
	// 每分钟增量: 1, 3, 2, 4 → 峰值 4，窗口总消耗 10，跨度 4 分钟，平均 2.5。
	w := buildWindow(base, 100, 101, 104, 106, 110)

	peak, avg, windowUsed, windowMinutes, n := w.stats()
	if n != 5 {
		t.Fatalf("采样数应为 5，实际 %d", n)
	}
	if !approxEqual(peak, 4) {
		t.Errorf("峰值应为 4，实际 %v", peak)
	}
	if !approxEqual(windowUsed, 10) {
		t.Errorf("窗口总消耗应为 10，实际 %v", windowUsed)
	}
	if !approxEqual(windowMinutes, 4) {
		t.Errorf("窗口跨度应为 4 分钟，实际 %v", windowMinutes)
	}
	if !approxEqual(avg, 2.5) {
		t.Errorf("平均每分钟应为 2.5，实际 %v", avg)
	}
}

func TestWindowStatsResetIgnored(t *testing.T) {
	base := time.Date(2026, 7, 24, 10, 0, 0, 0, time.UTC)
	// 第三点发生额度重置（120 → 5），负增量必须按 0 处理，
	// 峰值只看正常增量 5，窗口总消耗也不能出现负值。
	w := buildWindow(base, 110, 115, 120, 5, 8)

	peak, avg, windowUsed, _, _ := w.stats()
	if !approxEqual(peak, 5) {
		t.Errorf("重置后峰值应为 5，实际 %v", peak)
	}
	if windowUsed < 0 {
		t.Errorf("窗口总消耗不应为负，实际 %v", windowUsed)
	}
	if avg < 0 {
		t.Errorf("平均消耗不应为负，实际 %v", avg)
	}
}

func TestWindowStatsInsufficientSamples(t *testing.T) {
	base := time.Date(2026, 7, 24, 10, 0, 0, 0, time.UTC)
	w := buildWindow(base, 42)

	peak, avg, windowUsed, windowMinutes, n := w.stats()
	if n != 1 {
		t.Fatalf("采样数应为 1，实际 %d", n)
	}
	if peak != 0 || avg != 0 || windowUsed != 0 || windowMinutes != 0 {
		t.Errorf("单采样点应全部为 0，实际 peak=%v avg=%v used=%v min=%v", peak, avg, windowUsed, windowMinutes)
	}
}

func TestWindowPrunesBeyondWindow(t *testing.T) {
	base := time.Date(2026, 7, 24, 10, 0, 0, 0, time.UTC)
	w := &keyUsageWindow{}
	// 追加 15 个采样点（0..14 分钟），窗口只保留最近 usageWindowMinutes 分钟内的点。
	for i := 0; i < 15; i++ {
		w.append(usageSample{at: base.Add(time.Duration(i) * time.Minute), used: float64(i)})
	}
	if len(w.samples) == 0 {
		t.Fatal("窗口不应为空")
	}
	newest := w.samples[len(w.samples)-1].at
	oldest := w.samples[0].at
	if span := newest.Sub(oldest); span > usageWindowMinutes*time.Minute {
		t.Errorf("窗口跨度 %v 超过上限 %v", span, usageWindowMinutes*time.Minute)
	}
	// 最新点必须保留。
	if !w.samples[len(w.samples)-1].at.Equal(base.Add(14 * time.Minute)) {
		t.Errorf("最新采样点应为第 14 分钟，实际 %v", w.samples[len(w.samples)-1].at)
	}
}

func TestRevokeMinSamplesCoversFullWindow(t *testing.T) {
	base := time.Date(2026, 7, 24, 10, 0, 0, 0, time.UTC)
	// 5 个采样点只覆盖 4 分钟，不足以判定完整 5 分钟窗口的平均消耗。
	w := buildWindow(base, 0, 10, 20, 30, 40)
	_, _, _, windowMinutes, n := w.stats()
	if n >= usageRevokeMinSamples {
		t.Errorf("5 个采样点（跨度 %v 分钟）不应达到轮换判定门槛 %d", windowMinutes, usageRevokeMinSamples)
	}

	// 第 6 个点补齐后窗口跨度正好 5 分钟，才允许判定超额。
	w.append(usageSample{at: base.Add(5 * time.Minute), used: 50})
	_, _, _, windowMinutes, n = w.stats()
	if n < usageRevokeMinSamples {
		t.Errorf("6 个采样点应达到轮换判定门槛 %d，实际 %d", usageRevokeMinSamples, n)
	}
	if !approxEqual(windowMinutes, usageWindowMinutes) {
		t.Errorf("6 个采样点窗口跨度应为 %d 分钟，实际 %v", usageWindowMinutes, windowMinutes)
	}
}

func TestFinalizeUsageRotationCreatesFreshInventory(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DB().Exec(`INSERT INTO api_keys
		(id,user_id,pool_id,key_value,issuer_url,account,password,session_cookie,status,purchase_order_id,last_avg_per_min)
		VALUES ('old','u1','p1','old-key','https://sso','a@x.com','pw','old-session','sold','order-1',19.28)`); err != nil {
		t.Fatal(err)
	}
	newID, err := s.FinalizeUsageRotation("old", store.APIKey{
		PoolID: "p1", KeyValue: "new-key", IssuerURL: "https://sso",
		Account: "a@x.com", Password: "pw", SessionCookie: "new-session",
	}, 19.28)
	if err != nil {
		t.Fatal(err)
	}

	var oldUser, oldStatus, oldOrder string
	var oldAvg float64
	if err := s.DB().QueryRow(`SELECT user_id,status,purchase_order_id,last_avg_per_min FROM api_keys WHERE id='old'`).
		Scan(&oldUser, &oldStatus, &oldOrder, &oldAvg); err != nil {
		t.Fatal(err)
	}
	if oldUser != "u1" || oldStatus != "revoked" || oldOrder != "order-1" || !approxEqual(oldAvg, 19.28) {
		t.Fatalf("旧记录应保留所属/订单并标记已吊销: user=%s status=%s order=%s avg=%v", oldUser, oldStatus, oldOrder, oldAvg)
	}

	var newUser, newStatus, newOrder, poolID, account, password, issuerURL, sessionCookie string
	var newAvg float64
	if err := s.DB().QueryRow(`SELECT user_id,status,COALESCE(purchase_order_id,''),pool_id,account,password,issuer_url,session_cookie,last_avg_per_min
		FROM api_keys WHERE id=?`, newID).Scan(&newUser, &newStatus, &newOrder, &poolID, &account, &password, &issuerURL, &sessionCookie, &newAvg); err != nil {
		t.Fatal(err)
	}
	if newUser != "" || newStatus != "active" || newOrder != "" || newAvg != 0 {
		t.Fatalf("新记录应为无所属库存且点数归零: user=%q status=%s order=%q avg=%v", newUser, newStatus, newOrder, newAvg)
	}
	if poolID != "p1" || account != "a@x.com" || password != "pw" || issuerURL != "https://sso" || sessionCookie != "new-session" {
		t.Fatalf("新记录应继承账号资料: pool=%s account=%s password=%s issuer=%s session=%s", poolID, account, password, issuerURL, sessionCookie)
	}
}

func TestUpdateKeyStatusNeverTouchesRevoked(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DB().Exec(`INSERT INTO api_keys (id,user_id,key_value,status,purchase_order_id)
		VALUES ('r1','u1','kv1','revoked','order-1')`); err != nil {
		t.Fatal(err)
	}

	// 一次误判为存活的检测绝不能把吊销号复活成可售库存。
	if err := s.UpdateKeyStatus("r1", "active", "healthy"); err != nil {
		t.Fatal(err)
	}
	var status, user, order string
	if err := s.DB().QueryRow(`SELECT status,user_id,COALESCE(purchase_order_id,'') FROM api_keys WHERE id='r1'`).
		Scan(&status, &user, &order); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" || user != "u1" || order != "order-1" {
		t.Fatalf("存活检测后吊销号应原样保留: status=%s user=%s order=%s", status, user, order)
	}

	// 连续 403 也不能把吊销号改判为死号（否则会被当普通死号处理）。
	if err := s.UpdateKeyStatus("r1", "dead", "403"); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow(`SELECT status FROM api_keys WHERE id='r1'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" {
		t.Fatalf("403 检测后吊销号仍应为 revoked，实际 %s", status)
	}
}

func TestSaveKeyUsageAvgsPersistsForListKeys(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if _, err := s.DB().Exec(`INSERT INTO api_keys (id,key_value,status) VALUES ('k1','kv1','dead')`); err != nil {
		t.Fatal(err)
	}

	// 落库前列表回退值应为 0。
	list, err := s.ListKeys("")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].LastAvgPerMin != 0 {
		t.Fatalf("落库前 LastAvgPerMin 应为 0，实际 %+v", list)
	}

	if err := s.SaveKeyUsageAvgs(map[string]float64{"k1": 19.28}); err != nil {
		t.Fatal(err)
	}

	list, err = s.ListKeys("")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || !approxEqual(list[0].LastAvgPerMin, 19.28) {
		t.Fatalf("落库后 ListKeys 应回退显示 19.28，实际 %+v", list)
	}

	// 空 map 是无害的 no-op，且不清掉已有值。
	if err := s.SaveKeyUsageAvgs(nil); err != nil {
		t.Fatalf("空 map 不应报错: %v", err)
	}
	list, _ = s.ListKeys("")
	if !approxEqual(list[0].LastAvgPerMin, 19.28) {
		t.Errorf("空 map 调用后不应清掉已有值，实际 %v", list[0].LastAvgPerMin)
	}
}

func TestBeginKeyRevokeRemovesFromInventoryBeforeRemoteCall(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DB().Exec(`INSERT INTO api_keys (id,user_id,pool_id,key_value,session_cookie,status)
		VALUES ('k1','','p1','kv1','sess-1','active')`); err != nil {
		t.Fatal(err)
	}

	prev, session, err := s.BeginKeyRevoke("k1")
	if err != nil {
		t.Fatal(err)
	}
	if prev != "active" || session != "sess-1" {
		t.Fatalf("应返回原状态与 session: prev=%s session=%s", prev, session)
	}

	// 远端调用还没发出，但这条记录必须已经不在可售库存里，
	// 否则并发购买会把一个即将失效的 Key 交付给用户。
	var stock int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM api_keys
		WHERE status='active' AND (user_id='' OR user_id IS NULL)`).Scan(&stock); err != nil {
		t.Fatal(err)
	}
	if stock != 0 {
		t.Fatalf("预标记后可售库存应为 0，实际 %d", stock)
	}

	// 第二个管理员同时点吊销时必须被挡下，而不是重复发一次远端吊销。
	if _, _, err := s.BeginKeyRevoke("k1"); !errors.Is(err, store.ErrKeyAlreadyRevoked) {
		t.Fatalf("重复吊销应返回 store.ErrKeyAlreadyRevoked，实际 %v", err)
	}

	if err := s.FinishKeyRevoke("k1", "手动吊销 (原状态: active)"); err != nil {
		t.Fatal(err)
	}
	var status, note string
	if err := s.DB().QueryRow(`SELECT status,error_msg FROM api_keys WHERE id='k1'`).Scan(&status, &note); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" || note != "手动吊销 (原状态: active)" {
		t.Fatalf("吊销完成后应为 revoked 并写入备注: status=%s note=%s", status, note)
	}
}

func TestBeginKeyRevokeRejectsKeyWithoutSession(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// 手工导入的 Key 没有 session，无法调用远端 DeleteApiKey；
	// 这时绝不能把它标成 revoked——那只会凭空报废一个还活着的凭证。
	if _, err := s.DB().Exec(`INSERT INTO api_keys (id,user_id,key_value,status)
		VALUES ('k2','','kv2','active')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.BeginKeyRevoke("k2"); !errors.Is(err, store.ErrKeyNoSession) {
		t.Fatalf("无 session 应返回 store.ErrKeyNoSession，实际 %v", err)
	}
	var status string
	if err := s.DB().QueryRow(`SELECT status FROM api_keys WHERE id='k2'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "active" {
		t.Fatalf("被拒绝的吊销不应改动状态，实际 %s", status)
	}

	if _, _, err := s.BeginKeyRevoke("missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("不存在的 Key 应返回 ErrNoRows，实际 %v", err)
	}
}

func TestAbortKeyRevokeRestoresPreviousStatus(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DB().Exec(`INSERT INTO api_keys (id,user_id,key_value,session_cookie,status,purchase_order_id)
		VALUES ('k3','u1','kv3','sess-3','sold','order-1')`); err != nil {
		t.Fatal(err)
	}

	prev, _, err := s.BeginKeyRevoke("k3")
	if err != nil {
		t.Fatal(err)
	}
	// 远端吊销失败：状态必须回到出库态，用户手里的 Key 还能继续用。
	if err := s.AbortKeyRevoke("k3", prev, "吊销失败: network"); err != nil {
		t.Fatal(err)
	}
	var status, user, order, note string
	if err := s.DB().QueryRow(`SELECT status,user_id,COALESCE(purchase_order_id,''),error_msg FROM api_keys WHERE id='k3'`).
		Scan(&status, &user, &order, &note); err != nil {
		t.Fatal(err)
	}
	if status != "sold" || user != "u1" || order != "order-1" {
		t.Fatalf("回滚后应恢复出库态并保留所属: status=%s user=%s order=%s", status, user, order)
	}
	if note != "吊销失败: network" {
		t.Fatalf("回滚应写入失败原因，实际 %s", note)
	}

	// 回滚只针对自己刚打上的 revoked 标记；这里状态已是 sold，再回滚一次不能生效。
	if err := s.AbortKeyRevoke("k3", "active", "stale"); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow(`SELECT status FROM api_keys WHERE id='k3'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "sold" {
		t.Fatalf("重复回滚不应改动已恢复的状态，实际 %s", status)
	}
}
