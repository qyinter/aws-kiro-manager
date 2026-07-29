package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreBasicOps(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	s.EnsureAdmin("test-key")
	u, err := s.AuthByKey("test-key")
	if err != nil || !u.IsAdmin {
		t.Fatal("管理员创建/认证失败")
	}

	id, err := s.AddPool("AK", "SK", "us-east-1", "test")
	if err != nil || id == "" {
		t.Fatal("添加 AK/SK 失败")
	}
	list, _ := s.ListPool()
	if len(list) != 1 {
		t.Fatalf("池列表数量错误: %d", len(list))
	}

	user, err := s.CreateUser("alice", 1, 10, 50, 0, "https://hook.test")
	if err != nil || user.WebhookURL != "https://hook.test" {
		t.Fatal("创建用户失败")
	}

	keys := []APIKey{
		{KeyValue: "key1", Account: "acc1"},
		{KeyValue: "key2", Account: "acc2"},
	}
	n, _ := s.ImportKeys("", "", keys)
	if n != 2 {
		t.Fatalf("导入 key 数量错误: %d", n)
	}

	active, dead, total, err := s.CountKeysByStatus()
	if err != nil {
		t.Fatal(err)
	}
	if active != 2 || dead != 0 || total != 2 {
		t.Fatalf("key 状态统计错误: active=%d dead=%d total=%d", active, dead, total)
	}
}

// ── Kiro 原生 API Key 检测格式验证 ─────────────────────────────

func TestMigrateReservationLedgerCapsHistoricalCredit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "old.db")

	// 构造升级前的数据库：reservation_settlements 缺少 credited_count/settled，
	// 且有一条“预留3、提取5”的旧记录（物理提取超过本母号预留）。
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE reservation_settlements (
		id TEXT PRIMARY KEY,
		pool_id TEXT NOT NULL,
		user_id TEXT NOT NULL,
		reserved_count INTEGER NOT NULL,
		pulled_count INTEGER NOT NULL,
		outstanding_count INTEGER NOT NULL,
		charged_count INTEGER NOT NULL DEFAULT 0,
		shortfall_count INTEGER NOT NULL DEFAULT 0,
		balance_after INTEGER NOT NULL DEFAULT 0,
		created_at TEXT,
		UNIQUE(pool_id, user_id)
	)`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO reservation_settlements
		(id,pool_id,user_id,reserved_count,pulled_count,outstanding_count)
		VALUES ('r1','poolX','userY',3,5,0)`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	// NewStore 触发一次性迁移。
	s, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var credited, settled int
	if err := s.DB().QueryRow(`SELECT credited_count, settled FROM reservation_settlements WHERE id='r1'`).Scan(&credited, &settled); err != nil {
		t.Fatal(err)
	}
	// 旧记录只实际消耗了 MIN(5,3)=3 个抵扣，多出的 2 个提取应留给其他母号。
	if credited != 3 || settled != 1 {
		t.Fatalf("迁移应把历史抵扣封顶到 MIN(pulled,reserved)=3 并标记已结算，得到 credited=%d settled=%d", credited, settled)
	}
}

func TestDedupeKeepsMultipleDeliveredRecordsAndContinues(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DB().Exec("DROP INDEX idx_api_keys_key_value_unique"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("DROP TRIGGER trg_api_keys_prevent_duplicate_insert"); err != nil {
		t.Fatal(err)
	}
	_, err = s.DB().Exec(`INSERT INTO api_keys (id,user_id,key_value,status,purchase_order_id)
		VALUES ('dup-a','user-a','same-delivered-key','sold','order-a'),
		       ('dup-b','user-b','same-delivered-key','sold','order-b')`)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.dedupeAPIKeys(); err != nil {
		t.Fatalf("历史重复交付记录不应阻止启动: %v", err)
	}
	var count int
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_value='same-delivered-key'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("财务交付记录不应被自动删除: count=%d", count)
	}
	var warnings int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM sys_logs
		WHERE ip='startup' AND action LIKE '%已分配/已出库记录%'`).Scan(&warnings); err != nil {
		t.Fatal(err)
	}
	if warnings != 1 {
		t.Fatalf("应保留一条数据库完整性告警: warnings=%d", warnings)
	}
}

func TestHistoricalDuplicateKeysDoNotStopStartup(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "data.db")
	s, err := NewStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`
		DROP INDEX idx_api_keys_key_value_unique;
		DROP TRIGGER trg_api_keys_prevent_duplicate_insert;
		DROP TRIGGER trg_api_keys_prevent_duplicate_update;
	`); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO api_keys (id,user_id,key_value,status,purchase_order_id,created_at)
		VALUES ('legacy-a','user-a','legacy-duplicate','sold','order-a','2026-07-24 01:00:00'),
		       ('legacy-b','user-b','legacy-duplicate','sold','order-b','2026-07-24 02:00:00'),
		       ('legacy-stock','','legacy-duplicate','active','','2026-07-24 03:00:00')`); err != nil {
		s.Close()
		t.Fatal(err)
	}
	s.Close()

	reopened, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("历史重复 Key 不应阻止程序启动: %v", err)
	}
	defer reopened.Close()

	var total, delivered, quarantined int
	if err := reopened.db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_value='legacy-duplicate'").Scan(&total); err != nil {
		t.Fatal(err)
	}
	if err := reopened.db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_value='legacy-duplicate' AND status='sold'").Scan(&delivered); err != nil {
		t.Fatal(err)
	}
	if err := reopened.db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_value='legacy-duplicate' AND status='duplicate'").Scan(&quarantined); err != nil {
		t.Fatal(err)
	}
	if total != 3 || delivered != 2 || quarantined != 1 {
		t.Fatalf("历史记录应全部保留且额外库存被隔离: total=%d delivered=%d duplicate=%d", total, delivered, quarantined)
	}

	n, err := reopened.ImportKeys("", "", []APIKey{{KeyValue: "legacy-duplicate"}})
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("触发器应阻止新增重复 Key: imported=%d", n)
	}
}

func TestHistoricalUnassignedDuplicatesKeepOneActiveRow(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.DB().Exec("DROP INDEX idx_api_keys_key_value_unique"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("DROP TRIGGER trg_api_keys_prevent_duplicate_insert"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`INSERT INTO api_keys (id,key_value,status,created_at)
		VALUES ('old-dead','unassigned-duplicate','dead','2026-07-24 01:00:00'),
		       ('first-active','unassigned-duplicate','active','2026-07-24 02:00:00'),
		       ('second-active','unassigned-duplicate','active','2026-07-24 03:00:00')`); err != nil {
		t.Fatal(err)
	}
	if err := s.dedupeAPIKeys(); err != nil {
		t.Fatal(err)
	}
	var active, duplicate, dead int
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_value='unassigned-duplicate' AND status='active'").Scan(&active); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_value='unassigned-duplicate' AND status='duplicate'").Scan(&duplicate); err != nil {
		t.Fatal(err)
	}
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_value='unassigned-duplicate' AND status='dead'").Scan(&dead); err != nil {
		t.Fatal(err)
	}
	if active != 1 || duplicate != 1 || dead != 1 {
		t.Fatalf("应保留一条可售记录并隔离其余活动重复项: active=%d duplicate=%d dead=%d", active, duplicate, dead)
	}
}

func TestCleanStaleGenLogsMarksRunningAndReturnsDatabaseErrors(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateGenLog("u", "p", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CleanStaleGenLogs(); err != nil {
		t.Fatal(err)
	}
	var status, output string
	if err := s.DB().QueryRow("SELECT status,output FROM gen_logs WHERE id=?", id).Scan(&status, &output); err != nil {
		t.Fatal(err)
	}
	if status != "error" || !strings.Contains(output, "服务重启") {
		t.Fatalf("遗留日志未正确标记: status=%s output=%q", status, output)
	}
	s.Close()
	if err := s.CleanStaleGenLogs(); err == nil {
		t.Fatal("数据库关闭后清理应返回错误而不是崩溃或静默成功")
	}
}

// 数据库默认落在 data/ 子目录，与容器挂载 /app/data 的布局一致；
// 目录不存在时 NewStore 应自动建好，而不是让首次启动直接失败。
func TestNewStoreCreatesDatabaseDirectory(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "data", "data.db")

	s, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("data 目录不存在时应自动创建: %v", err)
	}
	defer s.Close()

	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("数据库文件应落在 data 子目录: %v", err)
	}
	// admin.key 跟随数据库目录，备份时和数据库一起被带走。
	if err := s.EnsureAdmin(""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dbPath), "admin.key")); err != nil {
		t.Fatalf("admin.key 应与数据库同目录: %v", err)
	}
}

// 「本轮未提取」显示的必须就是提取时真正被锁住的库存。
//
// 快照表 reservation_settlements 在母号出生时冻结承诺量，冻结时不看余额，
// 所以会留着余额已花光的用户。提取时那条 SQL 有 max_quota>0 会跳过他们，
// 页面若照单全收就会显示「给他留了 N 个」，而实际一个都没留——两边口径必须一致。
func TestPoolReservationsMatchesActualLock(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")

	pool, err := s.AddPool("AK", "SK", "us-east-1", "P")
	if err != nil {
		t.Fatal(err)
	}
	// payer 有余额，broke 余额花光了，两人都预留 2。
	if _, err := s.CreateUser("payer", 1, 10, 100, 2, ""); err != nil {
		t.Fatal(err)
	}
	broke, err := s.CreateUser("broke", 1, 10, 0, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	// 母号出生冻快照——注意这一步会把零余额的 broke 一起冻进去。
	if err := s.SnapshotPoolReservations(pool); err != nil {
		t.Fatal(err)
	}
	var snapshots int
	if err := s.DB().QueryRow("SELECT COUNT(*) FROM reservation_settlements WHERE pool_id=?", pool).Scan(&snapshots); err != nil {
		t.Fatal(err)
	}
	if snapshots != 2 {
		t.Fatalf("前提不成立：快照应冻结 2 人（含零余额的 broke），实际 %d", snapshots)
	}

	list, err := s.PoolReservations(pool)
	if err != nil {
		t.Fatal(err)
	}
	shown := 0
	for _, r := range list {
		if r.Outstanding > 0 {
			shown += r.Outstanding
		}
		if r.UserID == broke.ID {
			t.Errorf("余额为 0 的用户不该出现在未提取列表里（他提取时锁不住任何库存）：%+v", r)
		}
	}

	locked, err := ReservedOutstandingAll(s.DB(), pool)
	if err != nil {
		t.Fatal(err)
	}
	if shown != locked {
		t.Fatalf("页面显示的未提取(%d)必须等于实际锁定的库存(%d)", shown, locked)
	}
	if locked != 2 {
		t.Errorf("只有 payer 应锁住 2 个，实际 %d", locked)
	}
}

// 用户被删之后不可能再提取，也不该继续占着未提取的位置。
func TestPoolReservationsSkipsDeletedUser(t *testing.T) {
	s, err := NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.EnsureAdmin("admin-key")

	pool, _ := s.AddPool("AK", "SK", "us-east-1", "P")
	ghost, err := s.CreateUser("ghost", 1, 10, 100, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SnapshotPoolReservations(pool); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec("DELETE FROM users WHERE id=?", ghost.ID); err != nil {
		t.Fatal(err)
	}

	list, err := s.PoolReservations(pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range list {
		if r.Outstanding > 0 {
			t.Errorf("已删用户不该显示为未提取：%+v", r)
		}
	}
}
