package checker

import (
	"fmt"
	"kiro-manager/internal/config"
	"kiro-manager/internal/idgen"
	"kiro-manager/internal/kiro"
	"kiro-manager/internal/store"
	"strings"
	"testing"
)

func TestReservedGlobalOffsetCreditsAcrossPools(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")

	poolA, _ := s.AddPool("AK-A", "SK-A", "us-east-1", "poolA")
	poolB, _ := s.AddPool("AK-B", "SK-B", "us-east-1", "poolB")

	// vip 每个母号预留 3；两个母号共 6 个预留额度，开号时各自冻结快照。
	vip, _ := s.CreateUser("cross-vip", 1, 10, 100, 3, "")
	if err := s.SnapshotPoolReservations(poolA); err != nil {
		t.Fatal(err)
	}
	if err := s.SnapshotPoolReservations(poolB); err != nil {
		t.Fatal(err)
	}

	// vip 实际从母号 A 提取了 5 个 key（超过 A 单母号 3 个额度），购买扣费 5。
	for i := 0; i < 5; i++ {
		if _, err := s.DB().Exec(`INSERT INTO api_keys (id,user_id,pool_id,key_value,status)
			VALUES (?,?,?,?, 'sold')`, idgen.ID(), vip.ID, poolA, fmt.Sprintf("cross-key-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.DB().Exec("UPDATE users SET max_quota=95, used_quota=5 WHERE id=?", vip.ID); err != nil {
		t.Fatal(err)
	}

	c := NewChecker(s)
	// A 先死：累计提取 5，抵扣 min(3,5)=3，应扣 0。
	sA, err := c.settleAndExhaustPool(poolA, "dead", "2026-07-24 00:00:00", true)
	if err != nil {
		t.Fatal(err)
	}
	// B 后死：累计提取仍 5（含已置死 key），已用抵扣 3，可用 2，抵扣 min(3,2)=2，应扣 1。
	// A 里超额提取的 2 个成功抵扣了 B——旧逻辑会因物理归属漏掉，误扣 B 全额 3。
	sB, err := c.settleAndExhaustPool(poolB, "dead", "2026-07-24 00:00:01", true)
	if err != nil {
		t.Fatal(err)
	}

	if len(sA) != 1 || sA[0].credited != 3 || sA[0].charged != 0 {
		t.Fatalf("A 结算应抵扣3扣0: %+v", sA)
	}
	if len(sB) != 1 || sB[0].credited != 2 || sB[0].charged != 1 {
		t.Fatalf("B 结算应抵扣2扣1: %+v", sB)
	}

	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vip.ID).Scan(&quota)
	// 购买扣5 + 死亡仅再扣1 = 余额 94（总额度6 − 实际提取5 = 死亡应扣1）。
	if quota != 94 {
		t.Fatalf("跨母号全局抵扣后余额应为94，得到%d", quota)
	}
}

func TestReservedSnapshotFreezesAgainstReservedEdit(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-FREEZE", "SK-FREEZE", "us-east-1", "freeze")

	// 母号开号时 vip 预留仅 1，冻结快照。
	vip, _ := s.CreateUser("freeze-vip", 1, 10, 100, 1, "")
	if err := s.SnapshotPoolReservations(poolID); err != nil {
		t.Fatal(err)
	}

	// 开号之后管理员把预留改成 5。
	if _, err := s.DB().Exec("UPDATE users SET reserved=5 WHERE id=?", vip.ID); err != nil {
		t.Fatal(err)
	}

	// 母号死亡必须按开号时的快照 1 结算，而不是当前的 5。
	settlements, err := NewChecker(s).settleAndExhaustPool(poolID, "dead", "2026-07-24 00:00:00", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(settlements) != 1 || settlements[0].reserved != 1 || settlements[0].charged != 1 {
		t.Fatalf("应按冻结快照1结算，而非当前预留5: %+v", settlements)
	}
	var quota int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", vip.ID).Scan(&quota)
	if quota != 99 {
		t.Fatalf("按快照1扣费后余额应为99，得到%d", quota)
	}
}

func TestReservedSettlementToleratesDeletedUser(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-ORPHAN", "SK-ORPHAN", "us-east-1", "orphan")

	vip, _ := s.CreateUser("orphan-vip", 1, 10, 100, 2, "")
	if err := s.SnapshotPoolReservations(poolID); err != nil {
		t.Fatal(err)
	}

	// 仅有未结算快照的用户仍应可删除（快照是待处理的预留锁，不是财务记录）。
	if err := s.DeleteUser(vip.ID); err != nil {
		t.Fatalf("仅有未结算快照的用户应可删除: %v", err)
	}

	// 用户已删除，母号死亡结算不能因此卡死，仍需完成置死与 exhausted。
	settlements, err := NewChecker(s).settleAndExhaustPool(poolID, "dead", "2026-07-24 00:00:00", true)
	if err != nil {
		t.Fatalf("用户已删除时结算不应报错: %v", err)
	}
	if len(settlements) != 0 {
		t.Fatalf("已删除用户不应产生扣款: %+v", settlements)
	}
	var status string
	s.DB().QueryRow("SELECT status FROM pool WHERE id=?", poolID).Scan(&status)
	if status != "exhausted" {
		t.Fatalf("母号仍应正常 exhausted，得到 %s", status)
	}
	var unsettled int
	s.DB().QueryRow("SELECT COUNT(*) FROM reservation_settlements WHERE pool_id=? AND settled=0", poolID).Scan(&unsettled)
	if unsettled != 0 {
		t.Fatalf("孤儿快照应被关闭，剩余未结算 %d", unsettled)
	}
}

func TestReservedSettlementIgnoresLateReserver(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-LATE", "SK-LATE", "us-east-1", "late")

	// 母号开号时该用户预留为 0，不会生成快照。
	late, _ := s.CreateUser("late-vip", 1, 10, 100, 0, "")
	if err := s.SnapshotPoolReservations(poolID); err != nil {
		t.Fatal(err)
	}

	// 开号之后管理员才把预留从 0 改成 5。
	if _, err := s.DB().Exec("UPDATE users SET reserved=5 WHERE id=?", late.ID); err != nil {
		t.Fatal(err)
	}

	// 母号死亡不得追溯给这个开号后才加入的预留用户建权益并扣款。
	settlements, err := NewChecker(s).settleAndExhaustPool(poolID, "dead", "2026-07-24 00:00:00", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(settlements) != 0 {
		t.Fatalf("开号后才加入的预留用户不应被结算: %+v", settlements)
	}
	var quota, rows int
	s.DB().QueryRow("SELECT max_quota FROM users WHERE id=?", late.ID).Scan(&quota)
	s.DB().QueryRow("SELECT COUNT(*) FROM reservation_settlements WHERE pool_id=?", poolID).Scan(&rows)
	if quota != 100 || rows != 0 {
		t.Fatalf("后加入的预留用户不应被扣费也不应生成记录: quota=%d rows=%d", quota, rows)
	}
}

func TestSettleAndExhaustPoolIsAtomic(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-ATOMIC", "SK-ATOMIC", "us-east-1", "atomic")
	vip, _ := s.CreateUser("atomic-vip", 1, 10, 10, 2, "")
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "atomic-key-1"}, {KeyValue: "atomic-key-2"}}); err != nil {
		t.Fatal(err)
	}
	// 母号出生时冻结预留快照（模拟开号）；结算不再在死亡时补建快照。
	if err := s.SnapshotPoolReservations(poolID); err != nil {
		t.Fatal(err)
	}

	settlements, err := NewChecker(s).settleAndExhaustPool(poolID, "dead", "2026-07-24 00:00:00", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(settlements) != 1 || settlements[0].charged != 2 {
		t.Fatalf("预留结算结果不正确: %+v", settlements)
	}
	var quota, used, dead, rows int
	var status string
	if err := s.DB().QueryRow("SELECT max_quota,used_quota FROM users WHERE id=?", vip.ID).Scan(&quota, &used); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT status FROM pool WHERE id=?", poolID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE pool_id=? AND status='dead'", poolID).Scan(&dead); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM reservation_settlements WHERE pool_id=?", poolID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if quota != 8 || used != 2 || status != "exhausted" || dead != 2 || rows != 1 {
		t.Fatalf("死亡事务未原子完成: quota=%d used=%d status=%s dead=%d settlements=%d", quota, used, status, dead, rows)
	}
}

func TestSettleAndExhaustPoolSkipsSettlementWhenAutoGenerateOff(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-NOSETTLE", "SK-NOSETTLE", "us-east-1", "nosettle")
	vip, _ := s.CreateUser("nosettle-vip", 1, 10, 10, 2, "")
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "nosettle-key-1"}, {KeyValue: "nosettle-key-2"}}); err != nil {
		t.Fatal(err)
	}

	// auto_generate 关闭：母号死亡只置死 Key + exhausted，不扣用户预留
	settlements, err := NewChecker(s).settleAndExhaustPool(poolID, "dead", "2026-07-24 00:00:00", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(settlements) != 0 {
		t.Fatalf("关闭自动开号时不应产生结算记录: %+v", settlements)
	}
	var quota, used, dead, rows int
	var status string
	if err := s.DB().QueryRow("SELECT max_quota,used_quota FROM users WHERE id=?", vip.ID).Scan(&quota, &used); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT status FROM pool WHERE id=?", poolID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE pool_id=? AND status='dead'", poolID).Scan(&dead); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM reservation_settlements WHERE pool_id=?", poolID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if quota != 10 || used != 0 || rows != 0 {
		t.Fatalf("关闭自动开号时不应扣费: quota=%d used=%d settlements=%d", quota, used, rows)
	}
	if status != "exhausted" || dead != 2 {
		t.Fatalf("Key 置死与母号 exhausted 仍应完成: status=%s dead=%d", status, dead)
	}
}

func TestSettleAndExhaustPoolRollsBackOnStateConflict(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")
	poolID, _ := s.AddPool("AK-CONFLICT", "SK-CONFLICT", "us-east-1", "conflict")
	vip, _ := s.CreateUser("conflict-vip", 1, 10, 10, 3, "")
	if _, err := s.ImportKeys("", poolID, []store.APIKey{{KeyValue: "conflict-key"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("UPDATE pool SET status='exhausted' WHERE id=?", poolID); err != nil {
		t.Fatal(err)
	}

	if _, err := NewChecker(s).settleAndExhaustPool(poolID, "dead", "2026-07-24 00:00:00", true); err == nil {
		t.Fatal("母号状态冲突时应取消整个死亡事务")
	}
	var quota, used, settlements int
	var keyStatus string
	if err := s.DB().QueryRow("SELECT max_quota,used_quota FROM users WHERE id=?", vip.ID).Scan(&quota, &used); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT status FROM api_keys WHERE pool_id=?", poolID).Scan(&keyStatus); err != nil {
		t.Fatal(err)
	}
	// The birth snapshot created by ImportKeys legitimately persists; what must
	// roll back is the settlement itself — no row may end up settled/charged.
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM reservation_settlements WHERE pool_id=? AND settled=1", poolID).Scan(&settlements); err != nil {
		t.Fatal(err)
	}
	if quota != 10 || used != 0 || keyStatus != "active" || settlements != 0 {
		t.Fatalf("状态冲突时未完整回滚: quota=%d used=%d key=%s 已结算=%d", quota, used, keyStatus, settlements)
	}
}

func TestAutoGeneratePauseWindow(t *testing.T) {
	min := func(h, m int) int { return h*60 + m }

	// 同日窗口 01:00-08:00
	start, end, ok := ParsePauseWindow("01:00-08:00")
	if !ok {
		t.Fatal("01:00-08:00 应为合法窗口")
	}
	if !pauseWindowContains(start, end, min(1, 0)) || !pauseWindowContains(start, end, min(7, 59)) {
		t.Fatal("窗口内时刻应命中")
	}
	if pauseWindowContains(start, end, min(8, 0)) || pauseWindowContains(start, end, min(0, 59)) {
		t.Fatal("窗口外时刻不应命中（end 为开区间）")
	}

	// 跨零点窗口 23:00-07:00
	start, end, ok = ParsePauseWindow("23:00-07:00")
	if !ok {
		t.Fatal("23:00-07:00 应为合法窗口")
	}
	for _, cur := range []int{min(23, 0), min(23, 59), min(0, 0), min(6, 59)} {
		if !pauseWindowContains(start, end, cur) {
			t.Fatalf("跨零点窗口内时刻 %d 应命中", cur)
		}
	}
	for _, cur := range []int{min(7, 0), min(12, 0), min(22, 59)} {
		if pauseWindowContains(start, end, cur) {
			t.Fatalf("跨零点窗口外时刻 %d 不应命中", cur)
		}
	}

	// 空值/非法值 = 未启用
	for _, v := range []string{"", "junk", "08:00-08:00", "1:0-2:0"} {
		if _, _, ok := ParsePauseWindow(v); ok {
			t.Fatalf("%q 不应被解析为合法窗口", v)
		}
	}
}

// ── 402 判死 ────────────────────────────────────────────────────

// newSeqChecker 造一个按顺序吐出预设检测结果的 Checker：第 i 次抽样返回
// results[i]，用完之后一直返回最后一个。抽样顺序随机，所以用例里所有 Key 的
// 结果必须能互换。
func newSeqChecker(s *store.Store, results ...[2]string) *Checker {
	c := NewChecker(s)
	var n int
	c.checkKey = func(string, string, *config.Proxy) (string, string) {
		r := results[min(n, len(results)-1)]
		n++
		return r[0], r[1]
	}
	return c
}

func deadKeyCount(t *testing.T, s *store.Store, poolID string) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE pool_id=? AND status='dead'", poolID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func poolStatus(t *testing.T, s *store.Store, poolID string) string {
	t.Helper()
	var st string
	if err := s.DB().QueryRow("SELECT status FROM pool WHERE id=?", poolID).Scan(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

// newPoolWithKeys 建一个带 n 个存活 Key 的母号，并关掉自动开号——母号全死会
// 触发 RunGenerate 发真实 AWS 请求。
func newPoolWithKeys(t *testing.T, name string, n int) (*store.Store, string) {
	t.Helper()
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.EnsureAdmin("admin-key")
	s.Set("auto_generate", "false")
	poolID, _ := s.AddPool("AK-"+name, "SK-"+name, "us-east-1", name)
	keys := make([]store.APIKey, n)
	for i := range keys {
		keys[i] = store.APIKey{KeyValue: fmt.Sprintf("%s-key-%d", name, i)}
	}
	if _, err := s.ImportKeys("", poolID, keys); err != nil {
		t.Fatal(err)
	}
	return s, poolID
}

func payment(msg string) [2]string { return [2]string{"dead", kiro.PaymentDeadPrefix + msg} }
func forbidden(msg string) [2]string {
	return [2]string{"dead", "403: " + msg}
}

// 402 判死单个凭证的口径跟 403 一样，母号级别的门槛才不同：连续 3 个号都 402
// 才认母号已死。两个 402 只置死这两个凭证，母号保持 active。
func TestPaymentDeadNeedsThreeConsecutiveKeys(t *testing.T) {
	s, poolID := newPoolWithKeys(t, "402two", 5)
	c := newSeqChecker(s,
		payment("subscription expired"),
		payment("subscription expired"),
		[2]string{"active", ""},
	)
	c.checkOnce()

	if got := deadKeyCount(t, s, poolID); got != 2 {
		t.Fatalf("402 应跟 403 一样直接置死抽中的凭证，实际死亡 %d", got)
	}
	if got := poolStatus(t, s, poolID); got != "active" {
		t.Fatalf("只有 2 个号 402 时母号不该判死，实际 %s", got)
	}
}

// 连续 3 个号都 402 —— 母号判死，库存批量置死，等后台任务补号。
func TestPaymentDeadKillsPoolOnThreeConsecutiveKeys(t *testing.T) {
	s, poolID := newPoolWithKeys(t, "402three", 5)
	c := newSeqChecker(s, payment("subscription expired"))
	c.checkOnce()

	if got := deadKeyCount(t, s, poolID); got != 5 {
		t.Fatalf("母号判死后应批量置死全部 5 个 key，实际 %d", got)
	}
	if got := poolStatus(t, s, poolID); got != "exhausted" {
		t.Fatalf("连续 3 个号 402 后母号应 exhausted，实际 %s", got)
	}
	var errMsg string
	if err := s.DB().QueryRow("SELECT error_msg FROM api_keys WHERE pool_id=? LIMIT 1", poolID).Scan(&errMsg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errMsg, "402") {
		t.Fatalf("死亡原因应保留 402 线索，实际 %q", errMsg)
	}
}

// 中间夹一个存活就不叫连续：第 3 个号存活时母号必须保住。
func TestPaymentDeadStreakBrokenByHealthyKey(t *testing.T) {
	s, poolID := newPoolWithKeys(t, "402break", 5)
	c := newSeqChecker(s,
		payment("subscription expired"),
		payment("subscription expired"),
		[2]string{"active", ""},
		payment("subscription expired"),
	)
	c.checkOnce()

	if got := poolStatus(t, s, poolID); got != "active" {
		t.Fatalf("抽样里出现存活凭证时母号不该判死，实际 %s", got)
	}
}

// 403 的门槛不受影响：仍然是抽 2 个都死就判死，不会被拖到 3 个。
func TestForbiddenStillKillsPoolAtTwoKeys(t *testing.T) {
	s, poolID := newPoolWithKeys(t, "403two", 5)
	c := newSeqChecker(s, forbidden("Access denied"))
	c.checkOnce()

	if got := poolStatus(t, s, poolID); got != "exhausted" {
		t.Fatalf("403 抽 2 个都死就该判死母号，实际 %s", got)
	}
	if got := deadKeyCount(t, s, poolID); got != 5 {
		t.Fatalf("母号判死后应批量置死全部 5 个 key，实际 %d", got)
	}
}

// 403 和 402 混在一起时按更严的 402 门槛走：2 个不够，要抽满 3 个。
func TestMixedForbiddenAndPaymentUsesPaymentThreshold(t *testing.T) {
	s, poolID := newPoolWithKeys(t, "mixed", 5)
	c := newSeqChecker(s,
		forbidden("Access denied"),
		payment("subscription expired"),
		[2]string{"active", ""},
	)
	c.checkOnce()

	if got := poolStatus(t, s, poolID); got != "active" {
		t.Fatalf("死因含 402 时门槛应提到 3 个，实际母号被判死: %s", got)
	}
	if got := deadKeyCount(t, s, poolID); got != 2 {
		t.Fatalf("抽中的 2 个死号仍应各自置死，实际 %d", got)
	}
}

// 母号 Key 数不足 3 个时，「剩下的号全是 402」就是它能给出的全部证据，
// 不该因为凑不满 3 这个数字而永远挂着 active。
func TestPaymentDeadKillsSmallPoolWithAllKeysDead(t *testing.T) {
	s, poolID := newPoolWithKeys(t, "402small", 2)
	c := newSeqChecker(s, payment("subscription expired"))
	c.checkOnce()

	if got := poolStatus(t, s, poolID); got != "exhausted" {
		t.Fatalf("2 个 Key 的母号全 402 时应判死，实际 %s", got)
	}
}

// unknown（429/5xx/网络失败）没有结论：既不置死凭证，也不该让母号判死。
func TestUnknownNeverKillsPool(t *testing.T) {
	s, poolID := newPoolWithKeys(t, "unknown", 5)
	c := newSeqChecker(s, [2]string{"unknown", "429: rate limited"})
	c.checkOnce()

	if got := deadKeyCount(t, s, poolID); got != 0 {
		t.Fatalf("unknown 不该置死任何凭证，实际 %d", got)
	}
	if got := poolStatus(t, s, poolID); got != "active" {
		t.Fatalf("unknown 不该判死母号，实际 %s", got)
	}
}
