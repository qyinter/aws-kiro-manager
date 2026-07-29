// Package store 是数据层：表结构、迁移和全部 SQL 都收敛在这里。
// 它只依赖 config 等叶子包，不认识 HTTP，也不认识任何后台任务。
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"kiro-manager/internal/config"
	"kiro-manager/internal/idgen"
	"kiro-manager/internal/logsafe"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db          *sql.DB
	dbPath      string
	purchaseMu  sync.Mutex
	webhookMu   sync.Mutex
	webhookLast map[string]time.Time
	// redeemLocks 是按兑换码分片的幂等锁，详见 lockRedeemCode。刻意用定长数组
	// 而不是 map[code]*Mutex：后者会被伪造的随机码撑爆内存。
	redeemLocks [redeemLockShards]sync.Mutex
}

type PoolEntry struct {
	ID        string `json:"id"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
	Region    string `json:"region"`
	Status    string `json:"status"`
	Note      string `json:"note"`
	GenMode   string `json:"gen_mode"`
	Metadata  string `json:"metadata"`
	QuotaInfo string `json:"quota_info"`
	CreatedAt string `json:"created_at"`
}

type User struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	SecretKey   string `json:"secret_key"`
	IsAdmin     bool   `json:"is_admin"`
	MinPurchase int    `json:"min_purchase"`
	MaxPurchase int    `json:"max_purchase"`
	MaxQuota    int    `json:"max_quota"`
	UsedQuota   int    `json:"used_quota"`
	Reserved    int    `json:"reserved"`
	WebhookURL  string `json:"webhook_url"`
	CreatedAt   string `json:"created_at"`
}

type APIKey struct {
	ID            string `json:"id"`
	UserID        string `json:"user_id"`
	UserName      string `json:"user_name,omitempty"`
	PoolID        string `json:"pool_id"`
	KeyValue      string `json:"key_value"`
	IssuerURL     string `json:"issuer_url"`
	Account       string `json:"account"`
	Password      string `json:"password"`
	SessionCookie string `json:"session_cookie,omitempty"`
	Status        string `json:"status"`
	LastChecked   string `json:"last_checked"`
	ErrorMsg      string `json:"error_msg"`
	CreatedAt     string `json:"created_at"`
	// LastAvgPerMin 是持久化的最近一次平均每分钟消耗，仅 ListKeys 会填充。
	LastAvgPerMin float64 `json:"-"`
}

type GenLog struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	PoolID    string `json:"pool_id"`
	Count     int    `json:"count"`
	Status    string `json:"status"`
	Output    string `json:"output"`
	CreatedAt string `json:"created_at"`
}

type SysLog struct {
	ID        string `json:"id"`
	IP        string `json:"ip"`
	UserID    string `json:"user_id"`
	Action    string `json:"action"`
	CreatedAt string `json:"created_at"`
}

type PurchaseOrder struct {
	ClientOrderID string `json:"client_order_id"`
	UserID        string `json:"user_id"`
	UserName      string `json:"user_name"`
	IP            string `json:"ip"`
	Requested     int    `json:"requested"`
	Purchased     int    `json:"purchased"`
	CreatedAt     string `json:"created_at"`
}

func NewStore(path string) (*Store, error) {
	// 数据库默认落在 data/ 子目录（admin.key 也跟着放在同一目录），与容器里
	// 挂载 /app/data 的行为一致。目录不存在时自动建好，免掉一步部署前置操作。
	if dir := filepath.Dir(path); path != ":memory:" && dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("create database directory %s: %w", dir, err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// SQLite is a single-writer database. Keeping one shared connection makes
	// PRAGMA settings deterministic for every operation and avoids intermittent
	// "database is locked" failures between purchase, checker and log writers.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("enable sqlite WAL: %w", err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		db.Close()
		return nil, fmt.Errorf("set sqlite busy timeout: %w", err)
	}
	s := &Store{db: db, dbPath: path, webhookLast: make(map[string]time.Time)}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() { _ = s.db.Close() }

// DB 暴露底层连接，供上层在需要多语句事务时使用（提取、出库、结算等）。
// 普通的单条查询应优先走 Store 的具名方法，避免 SQL 散落到各处。
func (s *Store) DB() *sql.DB { return s.db }

// LockPurchase / UnlockPurchase 串行化所有会改动余额与库存归属的操作
// （提取 Key、出库、管理员改余额、兑换码充值），保证它们互不交叉。
func (s *Store) LockPurchase()   { s.purchaseMu.Lock() }
func (s *Store) UnlockPurchase() { s.purchaseMu.Unlock() }

// ProxyConfig 从全局设置读取动态代理；未配置时返回 nil。开号、额度采样、
// 存活检测等所有出站请求都用它，保证走同一个出口 IP。
func (s *Store) ProxyConfig() *config.Proxy {
	pc := &config.Proxy{
		Host:     s.Get("proxy_host"),
		Port:     s.Get("proxy_port"),
		Username: s.Get("proxy_username"),
		Password: s.Get("proxy_password"),
	}
	if !pc.IsSet() {
		return nil
	}
	return pc
}

func (s *Store) ensureColumn(table, column, definition string) error {
	rows, err := s.db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid, notNull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == column {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if found {
		return nil
	}
	_, err = s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition))
	return err
}

func (s *Store) hasColumn(table, column string) (bool, error) {
	rows, err := s.db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, columnType string
		var defaultValue interface{}
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// SnapshotReservationsSQL freezes each reserving user's promised quota for one
// pool. reserved_count = MIN(reserved, max_purchase) is captured at call time so
// later edits to users.reserved never rewrite an existing pool's settlement
// basis. INSERT OR IGNORE keeps the first (authoritative) snapshot, so calling
// it again — e.g. the safety net during settlement — never overwrites the value
// frozen when the pool was born. Params: (poolID+"_", poolID).
const SnapshotReservationsSQL = `INSERT OR IGNORE INTO reservation_settlements
	(id,pool_id,user_id,reserved_count,pulled_count,outstanding_count,charged_count,shortfall_count,balance_after,credited_count,settled)
	SELECT ? || u.id, ?, u.id, MAX(MIN(u.reserved,u.max_purchase),0), 0, 0, 0, 0, 0, 0, 0
	FROM users u
	WHERE u.is_admin=0 AND u.reserved>0 AND MIN(u.reserved,u.max_purchase)>0`

// SnapshotPoolReservations records the reservation snapshot for a freshly
// stocked pool. Called at generation time so the promised amount is frozen at
// pool birth, independent of later reserved edits or pool death timing.
func (s *Store) SnapshotPoolReservations(poolID string) error {
	_, err := s.db.Exec(SnapshotReservationsSQL, poolID+"_", poolID)
	return err
}

// migrateReservationLedger upgrades reservation_settlements from the old
// per-pool scheme to the global-offset ledger. It runs exactly once: the
// presence of the `settled` column marks the table as already migrated.
func (s *Store) migrateReservationLedger() error {
	migrated, err := s.hasColumn("reservation_settlements", "settled")
	if err != nil {
		return err
	}
	if migrated {
		return nil
	}
	// Run every step in one transaction. Adding the columns already flips the
	// idempotency guard, so if the process died between the ALTER and the seed
	// the migration would be skipped forever, leaving historical pulls to be
	// credited twice. All-or-nothing keeps the guard honest: a crash rolls back
	// the columns too, and restart re-runs the whole migration.
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`ALTER TABLE reservation_settlements ADD COLUMN credited_count INTEGER NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("add credited_count: %w", err)
	}
	if _, err := tx.Exec(`ALTER TABLE reservation_settlements ADD COLUMN settled INTEGER NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("add settled: %w", err)
	}
	// Every pre-existing row was written at pool death by the old per-pool
	// scheme, whose effective credit was MIN(pulled_count, reserved_count):
	// pulls beyond the pool's reservation were floored away, never credited.
	// Seed credited_count with that same MIN so the global ledger neither
	// re-credits those pulls nor over-consumes credit that a row with
	// pulled_count > reserved_count never actually used — the surplus pulls stay
	// available to offset other pools.
	if _, err := tx.Exec(`UPDATE reservation_settlements
		SET settled=1, credited_count=MIN(pulled_count, reserved_count)`); err != nil {
		return fmt.Errorf("seed historical settlements: %w", err)
	}
	// Backfill frozen snapshots for pools that are still active but were opened
	// before this upgrade, so their eventual death settles under the new ledger
	// (using the reserved amount current at upgrade time — the best available
	// approximation of their birth-time reservation).
	if _, err := tx.Exec(`INSERT OR IGNORE INTO reservation_settlements
		(id,pool_id,user_id,reserved_count,pulled_count,outstanding_count,charged_count,shortfall_count,balance_after,credited_count,settled)
		SELECT p.id || '_' || u.id, p.id, u.id, MAX(MIN(u.reserved,u.max_purchase),0), 0, 0, 0, 0, 0, 0, 0
		FROM pool p CROSS JOIN users u
		WHERE p.status='active' AND u.is_admin=0 AND u.reserved>0 AND MIN(u.reserved,u.max_purchase)>0`); err != nil {
		return fmt.Errorf("backfill active pool snapshots: %w", err)
	}
	return tx.Commit()
}

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS pool (
			id TEXT PRIMARY KEY,
			access_key TEXT NOT NULL,
			secret_key TEXT NOT NULL,
			region TEXT DEFAULT 'us-east-1',
			status TEXT DEFAULT 'active',
			note TEXT DEFAULT '',
			created_at TEXT DEFAULT (datetime('now','localtime'))
		);
		CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL UNIQUE,
			secret_key TEXT NOT NULL UNIQUE,
			is_admin INTEGER DEFAULT 0,
			min_purchase INTEGER DEFAULT 1,
			max_purchase INTEGER DEFAULT 10,
			max_quota INTEGER DEFAULT 100,
			used_quota INTEGER DEFAULT 0,
			pre_purchase INTEGER DEFAULT 0,
			webhook_url TEXT DEFAULT '',
			created_at TEXT DEFAULT (datetime('now','localtime'))
		);
		CREATE TABLE IF NOT EXISTS api_keys (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL DEFAULT '',
			pool_id TEXT DEFAULT '',
			key_value TEXT NOT NULL,
			issuer_url TEXT DEFAULT '',
			account TEXT DEFAULT '',
			password TEXT DEFAULT '',
			status TEXT DEFAULT 'active',
			last_checked TEXT DEFAULT '',
			error_msg TEXT DEFAULT '',
			created_at TEXT DEFAULT (datetime('now','localtime'))
		);
		CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);
			CREATE TABLE IF NOT EXISTS gen_logs (
			id TEXT PRIMARY KEY,
			user_id TEXT,
			pool_id TEXT,
			count INTEGER,
			status TEXT DEFAULT 'running',
			output TEXT DEFAULT '',
				created_at TEXT DEFAULT (datetime('now','localtime'))
			);
			CREATE TABLE IF NOT EXISTS purchase_orders (
				id TEXT PRIMARY KEY,
				user_id TEXT NOT NULL,
				client_order_id TEXT NOT NULL,
				ip TEXT DEFAULT '',
				requested_count INTEGER NOT NULL,
				purchased_count INTEGER NOT NULL,
				remaining INTEGER NOT NULL,
				response_json TEXT NOT NULL,
				created_at TEXT DEFAULT (datetime('now','localtime')),
				UNIQUE(user_id, client_order_id)
			);
			CREATE TABLE IF NOT EXISTS reservation_settlements (
				id TEXT PRIMARY KEY,
				pool_id TEXT NOT NULL,
				user_id TEXT NOT NULL,
				reserved_count INTEGER NOT NULL,
				pulled_count INTEGER NOT NULL,
				outstanding_count INTEGER NOT NULL,
				charged_count INTEGER NOT NULL DEFAULT 0,
				shortfall_count INTEGER NOT NULL DEFAULT 0,
				balance_after INTEGER NOT NULL DEFAULT 0,
				credited_count INTEGER NOT NULL DEFAULT 0,
				settled INTEGER NOT NULL DEFAULT 0,
				created_at TEXT DEFAULT (datetime('now','localtime')),
				UNIQUE(pool_id, user_id)
			);
		`)
	if err != nil {
		return err
	}
	columns := []struct {
		table, column, definition string
	}{
		{"users", "pre_purchase", "INTEGER DEFAULT 0"},
		{"users", "reserved", "INTEGER DEFAULT 0"},
		{"users", "used_quota", "INTEGER DEFAULT 0"},
		{"users", "webhook_url", "TEXT DEFAULT ''"},
		{"pool", "metadata", "TEXT DEFAULT ''"},
		// 开号模式挂在母号上：老库里的母号自动继承默认的 Group 模式。
		{"pool", "gen_mode", "TEXT DEFAULT 'group'"},
		{"pool", "quota_info", "TEXT DEFAULT ''"},
		{"api_keys", "purchase_order_id", "TEXT DEFAULT ''"},
		// 额度监控每轮采样成功后写入的最近一次平均每分钟消耗。消耗统计本身
		// 只在内存滚动窗口里，Key 一旦不再是 sold（如被判死）窗口即清空；
		// 持久化这一列让列表在窗口清空后仍能显示最后一次的消耗。
		{"api_keys", "last_avg_per_min", "REAL DEFAULT 0"},
		// Some very old databases predate api_keys.created_at. SQLite cannot
		// add a column with a non-constant datetime default, so legacy rows remain
		// empty (rather than fabricating a creation time) and a trigger below fills
		// the real database insertion time for every future row.
		{"api_keys", "session_cookie", "TEXT DEFAULT ''"},
		{"api_keys", "created_at", "TEXT DEFAULT ''"},
	}
	for _, column := range columns {
		if err := s.ensureColumn(column.table, column.column, column.definition); err != nil {
			return fmt.Errorf("ensure column %s.%s: %w", column.table, column.column, err)
		}
	}
	if err := s.migrateReservationLedger(); err != nil {
		return fmt.Errorf("migrate reservation ledger: %w", err)
	}
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS sys_logs (
		id TEXT PRIMARY KEY,
		ip TEXT DEFAULT '',
		user_id TEXT DEFAULT '',
		action TEXT NOT NULL,
		created_at TEXT DEFAULT (datetime('now','localtime'))
	)`); err != nil {
		return fmt.Errorf("create sys_logs: %w", err)
	}
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS webhook_logs (
		id TEXT PRIMARY KEY,
		pool_id TEXT DEFAULT '',
		event TEXT NOT NULL,
		event_id TEXT DEFAULT '',
		user_id TEXT DEFAULT '',
		user_name TEXT DEFAULT '',
		target TEXT DEFAULT '',
		attempt INTEGER DEFAULT 1,
		status TEXT NOT NULL,
		error TEXT DEFAULT '',
		duration_ms INTEGER DEFAULT 0,
		payload TEXT DEFAULT '',
		created_at TEXT DEFAULT (datetime('now','localtime'))
	)`); err != nil {
		return fmt.Errorf("create webhook_logs: %w", err)
	}
	if err := s.ensureRedeemSchema(); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE TRIGGER IF NOT EXISTS trg_api_keys_fill_created_at
		AFTER INSERT ON api_keys
		WHEN NEW.created_at IS NULL OR TRIM(NEW.created_at)=''
		BEGIN
			UPDATE api_keys SET created_at=datetime('now','localtime') WHERE id=NEW.id;
		END`); err != nil {
		return fmt.Errorf("create api key created_at trigger: %w", err)
	}
	indexStatements := []string{
		"CREATE INDEX IF NOT EXISTS idx_purchase_orders_created ON purchase_orders(created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_api_keys_purchase_order ON api_keys(user_id,purchase_order_id)",
		"CREATE INDEX IF NOT EXISTS idx_api_keys_user_created ON api_keys(user_id,created_at,id)",
		"CREATE INDEX IF NOT EXISTS idx_reservation_settlements_created ON reservation_settlements(created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_reservation_settlements_user ON reservation_settlements(user_id,settled)",
		// 下面几条支撑管理端的分页列表：都是「按过滤列定位 + 按时间倒序取一页」，
		// 没有索引时每翻一页都要全表扫一遍再建临时 B 树排序。
		"CREATE INDEX IF NOT EXISTS idx_api_keys_created ON api_keys(created_at DESC,id DESC)",
		"CREATE INDEX IF NOT EXISTS idx_api_keys_status_created ON api_keys(status,created_at DESC,id DESC)",
		"CREATE INDEX IF NOT EXISTS idx_api_keys_pool_created ON api_keys(pool_id,created_at DESC,id DESC)",
		"CREATE INDEX IF NOT EXISTS idx_sys_logs_created ON sys_logs(created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_webhook_logs_created ON webhook_logs(created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_gen_logs_created ON gen_logs(created_at DESC)",
	}
	for _, statement := range indexStatements {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("create migration index: %w", err)
		}
	}

	// CREATE TABLE IF NOT EXISTS will not retrofit UNIQUE constraints onto an
	// older table. Refuse to start if historical duplicate order IDs exist,
	// otherwise enforce the idempotency key at the database layer as well.
	var duplicateOrders int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM (
		SELECT user_id,client_order_id FROM purchase_orders
		GROUP BY user_id,client_order_id HAVING COUNT(*)>1
	)`).Scan(&duplicateOrders); err != nil {
		return fmt.Errorf("check duplicate purchase orders: %w", err)
	}
	if duplicateOrders > 0 {
		return fmt.Errorf("检测到 %d 组重复 client_order_id，请先备份并人工核对 purchase_orders", duplicateOrders)
	}
	if _, err := s.db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_purchase_orders_user_order_unique
		ON purchase_orders(user_id,client_order_id)`); err != nil {
		return fmt.Errorf("create purchase order unique index: %w", err)
	}

	// used_quota was historically never maintained. For rows that are still
	// zero, backfill the auditable portion from purchase and reservation logs.
	if _, err := s.db.Exec(`UPDATE users SET used_quota=
		COALESCE((SELECT SUM(purchased_count) FROM purchase_orders o WHERE o.user_id=users.id),0)+
		COALESCE((SELECT SUM(charged_count) FROM reservation_settlements r WHERE r.user_id=users.id),0)
		WHERE is_admin=0 AND used_quota=0`); err != nil {
		return fmt.Errorf("backfill used quota: %w", err)
	}
	if err := s.ensureAPIKeyDuplicateGuards(); err != nil {
		return err
	}
	if err := s.dedupeAPIKeys(); err != nil {
		return err
	}
	var duplicateKeyGroups int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM (
		SELECT key_value FROM api_keys WHERE key_value<>''
		GROUP BY key_value HAVING COUNT(*)>1
	)`).Scan(&duplicateKeyGroups); err != nil {
		return fmt.Errorf("check duplicate api keys after audit: %w", err)
	}
	if duplicateKeyGroups == 0 {
		if _, err := s.db.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_api_keys_key_value_unique ON api_keys(key_value) WHERE key_value<>''"); err != nil {
			return fmt.Errorf("create api key unique index: %w", err)
		}
	} else {
		// Historical duplicate rows must remain available for financial/customer
		// reconciliation. The triggers installed above prevent any new duplicate
		// values while allowing the service to keep running with the old evidence.
		if _, err := s.db.Exec("DROP INDEX IF EXISTS idx_api_keys_key_value_unique"); err != nil {
			return fmt.Errorf("drop incompatible api key unique index: %w", err)
		}
		log.Printf("[数据库完整性告警] 仍有 %d 组历史重复 API Key；已保留全部记录并继续启动，新重复写入已被阻止", duplicateKeyGroups)
	}
	return nil
}

// ensureAPIKeyDuplicateGuards prevents new duplicate values even when a legacy
// database contains historical duplicates and therefore cannot accept a
// UNIQUE index yet. INSERT uses RAISE(IGNORE) to retain ImportKeys' existing
// "skip duplicates" behavior; changing an existing row to a duplicate value
// is rejected explicitly.
func (s *Store) ensureAPIKeyDuplicateGuards() error {
	_, err := s.db.Exec(`
		CREATE TRIGGER IF NOT EXISTS trg_api_keys_prevent_duplicate_insert
		BEFORE INSERT ON api_keys
		WHEN NEW.key_value<>'' AND EXISTS (
			SELECT 1 FROM api_keys WHERE key_value=NEW.key_value
		)
		BEGIN
			SELECT RAISE(IGNORE);
		END;

		CREATE TRIGGER IF NOT EXISTS trg_api_keys_prevent_duplicate_update
		BEFORE UPDATE OF key_value ON api_keys
		WHEN NEW.key_value<>'' AND NEW.key_value<>OLD.key_value AND EXISTS (
			SELECT 1 FROM api_keys WHERE key_value=NEW.key_value AND id<>OLD.id
		)
		BEGIN
			SELECT RAISE(ABORT, 'duplicate api key');
		END;
	`)
	if err != nil {
		return fmt.Errorf("create api key duplicate guards: %w", err)
	}
	return nil
}

func (s *Store) addIntegrityWarning(action string) {
	log.Printf("[数据库完整性告警] %s", action)
	if _, err := s.db.Exec(`INSERT INTO sys_logs (id,ip,user_id,action) VALUES (?,?,?,?)`,
		idgen.ID(), "startup", "", action); err != nil {
		log.Printf("[数据库完整性告警] 写入 sys_logs 失败: %v", err)
	}
}

// dedupeAPIKeys no longer deletes historical rows or stops startup. It keeps
// every database record as evidence, logs durable warnings, and quarantines
// only extra unassigned active inventory as status=duplicate so the same
// credential cannot be sold again.
func (s *Store) dedupeAPIKeys() error {
	rows, err := s.db.Query(`SELECT key_value FROM api_keys WHERE key_value<>'' GROUP BY key_value HAVING COUNT(*)>1`)
	if err != nil {
		return err
	}
	var values []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		values = append(values, v)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	for _, v := range values {
		var total int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE key_value=?`, v).Scan(&total); err != nil {
			return err
		}

		var delivered int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM api_keys
			WHERE key_value=? AND (user_id<>'' OR status='sold' OR COALESCE(purchase_order_id,'')<>'')`, v).Scan(&delivered); err != nil {
			return err
		}

		var keepID string
		err := s.db.QueryRow(`SELECT id FROM api_keys WHERE key_value=?
			ORDER BY CASE
				WHEN user_id<>'' OR status='sold' OR COALESCE(purchase_order_id,'')<>'' THEN 0
				WHEN status='active' THEN 1
				WHEN status='unknown' THEN 2
				ELSE 3
			END,
			created_at, rowid LIMIT 1`, v).Scan(&keepID)
		if err != nil {
			return err
		}
		warning := "历史重复 API Key，记录已保留；额外未分配库存已隔离"
		res, err := s.db.Exec(`UPDATE api_keys
			SET status='duplicate',
				error_msg=CASE WHEN COALESCE(error_msg,'')='' THEN ? ELSE error_msg || '; ' || ? END
			WHERE key_value=? AND id<>?
			  AND (user_id='' OR user_id IS NULL)
			  AND COALESCE(purchase_order_id,'')=''
			  AND status IN ('active','unknown')`, warning, warning, v, keepID)
		if err != nil {
			return err
		}
		quarantined, err := res.RowsAffected()
		if err != nil {
			return err
		}

		fingerprint := logsafe.KeyFingerprint(v)
		if delivered > 1 {
			s.addIntegrityWarning(fmt.Sprintf(
				"同一 API Key（SHA256 前缀 %s）存在 %d 条已分配/已出库记录（共 %d 条）；已保留全部记录并继续启动，请人工核账；另隔离 %d 条未分配库存",
				fingerprint, delivered, total, quarantined))
		} else {
			s.addIntegrityWarning(fmt.Sprintf(
				"同一 API Key（SHA256 前缀 %s）存在 %d 条历史记录；已保留全部记录并继续启动，隔离 %d 条额外未分配库存",
				fingerprint, total, quarantined))
		}
	}
	return nil
}

func (s *Store) EnsureAdmin(key string) error {
	var count int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin=1").Scan(&count); err != nil {
		return fmt.Errorf("admin lookup failed: %w", err)
	}
	if count > 0 {
		log.Printf("Admin account ready")
		return nil
	}
	generated := key == ""
	if generated {
		key = idgen.Key("adm-")
	}
	adminID := idgen.ID()
	if _, err := s.db.Exec("INSERT INTO users (id,name,secret_key,is_admin,max_quota) VALUES (?,'admin',?,1,999999)", adminID, key); err != nil {
		return fmt.Errorf("admin creation failed: %w", err)
	}
	if generated {
		keyPath := "admin.key"
		if s.dbPath != "" && s.dbPath != ":memory:" {
			keyPath = filepath.Join(filepath.Dir(s.dbPath), "admin.key")
		}
		cleanup := func(cause error) error {
			if _, deleteErr := s.db.Exec("DELETE FROM users WHERE id=? AND is_admin=1", adminID); deleteErr != nil {
				return fmt.Errorf("%v；且回滚管理员记录失败: %w", cause, deleteErr)
			}
			return cause
		}
		if err := os.WriteFile(keyPath, []byte(key+"\n"), 0o600); err != nil {
			return cleanup(fmt.Errorf("write initial admin key file: %w", err))
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			_ = os.Remove(keyPath)
			return cleanup(fmt.Errorf("secure initial admin key file: %w", err))
		}
		log.Printf("Admin created; initial key written to %s (mode 0600)", keyPath)
		return nil
	}
	log.Printf("Admin created from configured key")
	return nil
}

// ── Auth ──────────────────────────────────────────────────────────

func (s *Store) AuthByKey(key string) (*User, error) {
	var u User
	var adm int
	err := s.db.QueryRow(
		`SELECT id,name,secret_key,is_admin,min_purchase,max_purchase,max_quota,used_quota,COALESCE(reserved,0),webhook_url,created_at
		 FROM users WHERE secret_key=?`, key,
	).Scan(&u.ID, &u.Name, &u.SecretKey, &adm, &u.MinPurchase, &u.MaxPurchase, &u.MaxQuota, &u.UsedQuota, &u.Reserved, &u.WebhookURL, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	u.IsAdmin = adm == 1
	return &u, nil
}

// ── Pool ──────────────────────────────────────────────────────────

func (s *Store) ListPool() ([]PoolEntry, error) {
	rows, err := s.db.Query("SELECT id,access_key,secret_key,region,status,note,COALESCE(gen_mode,'group'),COALESCE(metadata,''),COALESCE(quota_info,''),created_at FROM pool ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, created_at ASC")
	if err != nil {
		return []PoolEntry{}, err
	}
	defer rows.Close()
	var out []PoolEntry
	for rows.Next() {
		var p PoolEntry
		if err := rows.Scan(&p.ID, &p.AccessKey, &p.SecretKey, &p.Region, &p.Status, &p.Note, &p.GenMode, &p.Metadata, &p.QuotaInfo, &p.CreatedAt); err != nil {
			return []PoolEntry{}, err
		}
		p.GenMode = config.NormalizeGenMode(p.GenMode)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return []PoolEntry{}, err
	}
	if out == nil {
		return []PoolEntry{}, nil
	}
	return out, nil
}

// AddPool 按默认的 Group 订阅模式登记母号。
func (s *Store) AddPool(ak, sk, region, note string) (string, error) {
	return s.AddPoolMode(ak, sk, region, note, config.GenModeGroup)
}

// AddPoolMode 登记母号并指定它的开号模式。
func (s *Store) AddPoolMode(ak, sk, region, note, genMode string) (string, error) {
	id := idgen.ID()
	if region == "" {
		region = "us-east-1"
	}
	_, err := s.db.Exec("INSERT INTO pool (id,access_key,secret_key,region,note,gen_mode) VALUES (?,?,?,?,?,?)",
		id, ak, sk, region, note, config.NormalizeGenMode(genMode))
	return id, err
}

func (s *Store) DeletePool(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var keys, settlements int
	if err := tx.QueryRow("SELECT COUNT(*) FROM api_keys WHERE pool_id=?", id).Scan(&keys); err != nil {
		return err
	}
	// Only settled rows are real financial records worth protecting. Unsettled
	// snapshots are pending reservation locks and must not permanently block
	// deletion of an otherwise empty pool.
	if err := tx.QueryRow("SELECT COUNT(*) FROM reservation_settlements WHERE pool_id=? AND settled=1", id).Scan(&settlements); err != nil {
		return err
	}
	if keys > 0 || settlements > 0 {
		return fmt.Errorf("该母号仍有关联数据（Key %d、预留结算 %d），不能直接删除", keys, settlements)
	}
	// Drop this pool's pending snapshots in the same transaction, so deletion
	// never leaves an orphan snapshot behind.
	if _, err := tx.Exec("DELETE FROM reservation_settlements WHERE pool_id=? AND settled=0", id); err != nil {
		return err
	}
	res, err := tx.Exec("DELETE FROM pool WHERE id=?", id)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

func (s *Store) UpdatePoolStatus(id, status string) error {
	res, err := s.db.Exec("UPDATE pool SET status=? WHERE id=?", status, id)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdatePoolGenMode(id, genMode string) error {
	res, err := s.db.Exec("UPDATE pool SET gen_mode=? WHERE id=?", config.NormalizeGenMode(genMode), id)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdatePoolMetadata(id, metadata string) error {
	res, err := s.db.Exec("UPDATE pool SET metadata=? WHERE id=?", metadata, id)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdatePoolQuotaInfo(id, quotaInfo string) error {
	res, err := s.db.Exec("UPDATE pool SET quota_info=? WHERE id=?", quotaInfo, id)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) GetPool(id string) (*PoolEntry, error) {
	var p PoolEntry
	err := s.db.QueryRow(
		"SELECT id,access_key,secret_key,region,status,note,COALESCE(gen_mode,'group'),COALESCE(metadata,''),COALESCE(quota_info,''),created_at FROM pool WHERE id=?", id,
	).Scan(&p.ID, &p.AccessKey, &p.SecretKey, &p.Region, &p.Status, &p.Note, &p.GenMode, &p.Metadata, &p.QuotaInfo, &p.CreatedAt)
	if err != nil {
		return nil, err
	}
	p.GenMode = config.NormalizeGenMode(p.GenMode)
	return &p, nil
}

func (s *Store) GetActivePool() (*PoolEntry, error) {
	var p PoolEntry
	err := s.db.QueryRow(
		"SELECT id,access_key,secret_key,region,status,note,COALESCE(gen_mode,'group'),COALESCE(metadata,''),COALESCE(quota_info,''),created_at FROM pool WHERE status='active' ORDER BY created_at ASC LIMIT 1",
	).Scan(&p.ID, &p.AccessKey, &p.SecretKey, &p.Region, &p.Status, &p.Note, &p.GenMode, &p.Metadata, &p.QuotaInfo, &p.CreatedAt)
	if err != nil {
		return nil, err
	}
	p.GenMode = config.NormalizeGenMode(p.GenMode)
	return &p, nil
}

// ── Users ─────────────────────────────────────────────────────────

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.db.Query(
		"SELECT id,name,secret_key,is_admin,min_purchase,max_purchase,max_quota,used_quota,COALESCE(reserved,0),webhook_url,created_at FROM users ORDER BY created_at")
	if err != nil {
		return []User{}, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var adm int
		if err := rows.Scan(&u.ID, &u.Name, &u.SecretKey, &adm, &u.MinPurchase, &u.MaxPurchase, &u.MaxQuota, &u.UsedQuota, &u.Reserved, &u.WebhookURL, &u.CreatedAt); err != nil {
			return []User{}, err
		}
		u.IsAdmin = adm == 1
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return []User{}, err
	}
	if out == nil {
		return []User{}, nil
	}
	return out, nil
}

func (s *Store) CreateUser(name string, minP, maxP, maxQ, reserved int, webhook string) (*User, error) {
	id := idgen.ID()
	key := idgen.Key("usr-")
	_, err := s.db.Exec(
		"INSERT INTO users (id,name,secret_key,min_purchase,max_purchase,max_quota,reserved,webhook_url) VALUES (?,?,?,?,?,?,?,?)",
		id, name, key, minP, maxP, maxQ, reserved, webhook)
	if err != nil {
		return nil, err
	}
	return &User{ID: id, Name: name, SecretKey: key, MinPurchase: minP, MaxPurchase: maxP, MaxQuota: maxQ, Reserved: reserved, WebhookURL: webhook}, nil
}

var ErrUserQuotaChanged = errors.New("user quota changed")

func (s *Store) UpdateUser(id string, minP, maxP, maxQ, reserved int, webhook string, expectedMaxQ int) error {
	res, err := s.db.Exec(`UPDATE users
		SET min_purchase=?,max_purchase=?,max_quota=?,reserved=?,webhook_url=?
		WHERE id=? AND is_admin=0 AND max_quota=?`,
		minP, maxP, maxQ, reserved, webhook, id, expectedMaxQ)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 1 {
		return nil
	}

	var current int
	err = s.db.QueryRow("SELECT max_quota FROM users WHERE id=? AND is_admin=0", id).Scan(&current)
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: current=%d", ErrUserQuotaChanged, current)
}

func (s *Store) TotalReserved() int {
	var total int
	s.db.QueryRow("SELECT COALESCE(SUM(reserved),0) FROM users WHERE is_admin=0 AND reserved>0").Scan(&total)
	return total
}

func (s *Store) DeleteUser(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var keys, orders, settlements int
	if err := tx.QueryRow("SELECT COUNT(*) FROM api_keys WHERE user_id=?", id).Scan(&keys); err != nil {
		return err
	}
	if err := tx.QueryRow("SELECT COUNT(*) FROM purchase_orders WHERE user_id=?", id).Scan(&orders); err != nil {
		return err
	}
	// Count only settled rows: a reserving user accrues an unsettled snapshot in
	// every generated pool, and those pending locks must not make the user
	// permanently undeletable.
	if err := tx.QueryRow("SELECT COUNT(*) FROM reservation_settlements WHERE user_id=? AND settled=1", id).Scan(&settlements); err != nil {
		return err
	}
	if keys > 0 || orders > 0 || settlements > 0 {
		return fmt.Errorf("用户仍有关联数据（Key %d、订单 %d、预留结算 %d），不能直接删除", keys, orders, settlements)
	}
	// Drop this user's pending snapshots in the same transaction so no orphan is
	// left behind (settleReservedQuotaTx also tolerates a missing user as a
	// belt-and-suspenders guard against manual DB surgery).
	if _, err := tx.Exec("DELETE FROM reservation_settlements WHERE user_id=? AND settled=0", id); err != nil {
		return err
	}
	res, err := tx.Exec("DELETE FROM users WHERE id=? AND is_admin=0", id)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

// ── API Keys ──────────────────────────────────────────────────────

func (s *Store) ListKeys(userID string) ([]APIKey, error) {
	q := `SELECT k.id,k.user_id,COALESCE(u.name,''),k.pool_id,k.key_value,
	        k.issuer_url,k.account,k.password,COALESCE(k.session_cookie,''),k.status,k.last_checked,k.error_msg,k.created_at,COALESCE(k.last_avg_per_min,0)
	      FROM api_keys k LEFT JOIN users u ON k.user_id=u.id`
	var args []interface{}
	if userID != "" {
		q += " WHERE k.user_id=?"
		args = append(args, userID)
	}
	q += " ORDER BY k.created_at DESC"
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return []APIKey{}, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.UserName, &k.PoolID, &k.KeyValue,
			&k.IssuerURL, &k.Account, &k.Password, &k.SessionCookie, &k.Status, &k.LastChecked, &k.ErrorMsg, &k.CreatedAt, &k.LastAvgPerMin); err != nil {
			return []APIKey{}, err
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return []APIKey{}, err
	}
	if out == nil {
		return []APIKey{}, nil
	}
	return out, nil
}

// ReservationStatus is one reserving user's progress for a single pool: how many
// keys were reserved for them at the pool's birth, how many they have physically
// pulled from that pool, and how many are still outstanding (locked, not taken).
type ReservationStatus struct {
	UserID      string `json:"user_id"`
	Name        string `json:"name"`
	Reserved    int    `json:"reserved"`
	Pulled      int    `json:"pulled"`
	Outstanding int    `json:"outstanding"`
}

// PoolReservations lists each reserving user's pull progress for one pool, using
// the frozen birth snapshot (settled=0) joined with that pool's physical pulls.
// This answers "who still hasn't taken their reserved keys from this 母号".
//
// The displayed reservation is capped by the user's LIVE users.reserved so that
// an admin lowering or clearing a reservation immediately drops that user from
// the card (their live lock already honors the new value). A deleted user has no
// live row, so their frozen snapshot count is kept for the audit view. This only
// affects display — death settlement still bills the frozen snapshot on purpose.
func (s *Store) PoolReservations(poolID string) ([]ReservationStatus, error) {
	// 这里的筛选条件必须和 ReservedOutstandingForOthers 保持一致，否则页面会
	// 显示「给某人留了 N 个」而实际一个都没锁住。快照表是母号出生时冻的，冻的
	// 那一刻既不看余额，也预料不到人以后会被删；而真正锁库存的那条 SQL 是从
	// users 实时算的，要求人还在、有预留、且余额>0。所以这里用 INNER JOIN 排掉
	// 已删用户，并补上 reserved/max_quota 的门槛——两边口径对齐，页面数字才等于
	// 实际被锁走的库存。
	rows, err := s.db.Query(`
		SELECT rs.user_id, u.name,
			MIN(rs.reserved_count, MAX(MIN(u.reserved, u.max_purchase), 0)) AS eff_reserved,
			COALESCE(pulled.cnt,0)
		FROM reservation_settlements rs
		JOIN users u ON u.id = rs.user_id
		LEFT JOIN (
			SELECT user_id, COUNT(*) AS cnt FROM api_keys
			WHERE pool_id=? AND user_id<>'' AND user_id IS NOT NULL
			GROUP BY user_id
		) pulled ON pulled.user_id = rs.user_id
		WHERE rs.pool_id=? AND rs.settled=0
			AND u.is_admin=0 AND u.reserved>0 AND u.max_quota>0
		ORDER BY (eff_reserved - COALESCE(pulled.cnt,0)) DESC, u.name ASC`, poolID, poolID)
	if err != nil {
		return []ReservationStatus{}, err
	}
	defer rows.Close()
	out := []ReservationStatus{}
	for rows.Next() {
		var rstat ReservationStatus
		if err := rows.Scan(&rstat.UserID, &rstat.Name, &rstat.Reserved, &rstat.Pulled); err != nil {
			return []ReservationStatus{}, err
		}
		rstat.Outstanding = rstat.Reserved - rstat.Pulled
		if rstat.Outstanding < 0 {
			rstat.Outstanding = 0
		}
		out = append(out, rstat)
	}
	if err := rows.Err(); err != nil {
		return []ReservationStatus{}, err
	}
	return out, nil
}

// FirstKeyCreatedAt returns the earliest non-empty api_keys.created_at value
// assigned to the authenticated user. It never reads or returns key_value.
// All statuses are included because account validity starts from the first
// database Key record, even if that record later became dead or duplicated.
func (s *Store) FirstKeyCreatedAt(userID string) (*string, int, error) {
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE user_id=?`, userID).Scan(&total); err != nil {
		return nil, 0, err
	}

	var createdAt string
	err := s.db.QueryRow(`SELECT created_at FROM api_keys
		WHERE user_id=? AND created_at IS NOT NULL AND TRIM(created_at)<>''
		  AND julianday(created_at) IS NOT NULL
		ORDER BY julianday(created_at) ASC,id ASC LIMIT 1`, userID).Scan(&createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, total, nil
	}
	if err != nil {
		return nil, 0, err
	}
	return &createdAt, total, nil
}

func (s *Store) ImportKeys(userID, poolID string, keys []APIKey) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	// A pool's reservation snapshot is frozen at its first stocking (birth), in
	// the SAME transaction as the keys. Detecting birth here — before inserting —
	// means both auto-generation and manual /api/keys/import get a snapshot, and
	// a snapshot failure rolls the keys back, so no key is ever purchasable
	// before its pool's settlement basis exists.
	firstStock := false
	if poolID != "" {
		var existing int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE pool_id=?`, poolID).Scan(&existing); err != nil {
			return 0, err
		}
		firstStock = existing == 0
	}

	n := 0
	for _, k := range keys {
		k.KeyValue = strings.TrimSpace(k.KeyValue)
		if k.KeyValue == "" {
			continue
		}
		uid := userID
		if k.UserID != "" {
			uid = k.UserID
		}
		pid := poolID
		if k.PoolID != "" {
			pid = k.PoolID
		}
		res, err := tx.Exec(
			"INSERT OR IGNORE INTO api_keys (id,user_id,pool_id,key_value,issuer_url,account,password,session_cookie) VALUES (?,?,?,?,?,?,?,?)",
			idgen.ID(), uid, pid, k.KeyValue, k.IssuerURL, k.Account, k.Password, k.SessionCookie)
		if err != nil {
			return 0, err
		}
		changed, err := res.RowsAffected()
		if err != nil {
			return 0, err
		}
		if changed == 1 {
			n++
		}
	}
	if firstStock && n > 0 {
		if _, err := tx.Exec(SnapshotReservationsSQL, poolID+"_", poolID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// SaveKeyUsageAvgs 批量持久化每个 Key 最近一次的平均每分钟消耗，供窗口清空
// 后的列表回退显示使用。整批放在一个事务里，尽量减少写放大。
func (s *Store) SaveKeyUsageAvgs(avgs map[string]float64) error {
	if len(avgs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare("UPDATE api_keys SET last_avg_per_min=? WHERE id=?")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for id, avg := range avgs {
		if _, err := stmt.Exec(avg, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// FinalizeUsageRotation keeps the delivered record as audit history and adds the
// replacement as fresh, unassigned inventory. The remote revoke must succeed
// before this transaction is called.
func (s *Store) FinalizeUsageRotation(oldKeyID string, replacement APIKey, avgPerMin float64) (string, error) {
	replacement.KeyValue = strings.TrimSpace(replacement.KeyValue)
	if replacement.KeyValue == "" {
		return "", fmt.Errorf("replacement key is empty")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	now := time.Now().Format("2006-01-02 15:04:05")
	res, err := tx.Exec(`UPDATE api_keys
		SET status='revoked', error_msg=?, last_checked=?, last_avg_per_min=?
		WHERE id=? AND status='sold'`, fmt.Sprintf("超额轮换: avg=%.2f", avgPerMin), now, avgPerMin, oldKeyID)
	if err != nil {
		return "", err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return "", err
	}
	if changed != 1 {
		return "", sql.ErrNoRows
	}

	newID := idgen.ID()
	_, err = tx.Exec(`INSERT INTO api_keys
		(id,user_id,pool_id,key_value,issuer_url,account,password,session_cookie,status,last_avg_per_min)
		VALUES (?,'',?,?,?,?,?,?,'active',0)`, newID, replacement.PoolID,
		replacement.KeyValue, replacement.IssuerURL, replacement.Account,
		replacement.Password, replacement.SessionCookie)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return newID, nil
}

// 手动吊销的两个前置失败原因，交给 handler 翻译成对应的 HTTP 状态码。
var (
	ErrKeyAlreadyRevoked = errors.New("该 Key 已吊销")
	ErrKeyNoSession      = errors.New("该 Key 缺少登录 session，无法远端吊销")
)

// BeginKeyRevoke 在发起远端 DeleteApiKey 之前，先把 Key 移出可售库存并返回
// 它原本的状态和 session。先落库再走网络（而不是反过来）是为了堵住并发购买：
// 一旦标记为 revoked，其他事务就再也拿不到这个凭证，不会把一个马上要被远端
// 杀掉的 Key 交付给用户。远端吊销失败时调用方必须用 AbortKeyRevoke 回滚。
func (s *Store) BeginKeyRevoke(id string) (prevStatus, sessionCookie string, err error) {
	s.purchaseMu.Lock()
	defer s.purchaseMu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()

	if err := tx.QueryRow(`SELECT status,COALESCE(session_cookie,'')
		FROM api_keys WHERE id=?`, id).Scan(&prevStatus, &sessionCookie); err != nil {
		return "", "", err
	}
	if prevStatus == "revoked" {
		return prevStatus, "", ErrKeyAlreadyRevoked
	}
	sessionCookie = strings.TrimSpace(sessionCookie)
	if sessionCookie == "" {
		return prevStatus, "", ErrKeyNoSession
	}

	now := time.Now().Format("2006-01-02 15:04:05")
	res, err := tx.Exec(`UPDATE api_keys SET status='revoked',error_msg=?,last_checked=?
		WHERE id=? AND status<>'revoked'`, "手动吊销中…", now, id)
	if err != nil {
		return "", "", err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return "", "", err
	}
	if changed != 1 {
		return "", "", sql.ErrNoRows
	}
	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	return prevStatus, sessionCookie, nil
}

// FinishKeyRevoke 在远端吊销成功后写入最终备注，状态保持 revoked。
func (s *Store) FinishKeyRevoke(id, note string) error {
	now := time.Now().Format("2006-01-02 15:04:05")
	_, err := s.db.Exec(`UPDATE api_keys SET error_msg=?,last_checked=?
		WHERE id=? AND status='revoked'`, note, now, id)
	return err
}

// AbortKeyRevoke 把 BeginKeyRevoke 的预标记回滚成原状态。只回滚仍处于
// revoked 的行，避免覆盖这期间由检测或轮换写入的新状态。
func (s *Store) AbortKeyRevoke(id, prevStatus, errMsg string) error {
	now := time.Now().Format("2006-01-02 15:04:05")
	_, err := s.db.Exec(`UPDATE api_keys SET status=?,error_msg=?,last_checked=?
		WHERE id=? AND status='revoked'`, prevStatus, errMsg, now, id)
	return err
}

func (s *Store) GetKeySessionCookie(id string) (string, error) {
	var sc string
	err := s.db.QueryRow("SELECT COALESCE(session_cookie,'') FROM api_keys WHERE id=?", id).Scan(&sc)
	if err != nil {
		return "", err
	}
	return sc, nil
}

func (s *Store) UpdateKeySessionCookie(id, sessionCookie string) error {
	res, err := s.db.Exec("UPDATE api_keys SET session_cookie=? WHERE id=?", sessionCookie, id)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdateKeyStatus(id, status, errMsg string) error {
	if status != "active" && status != "dead" {
		return fmt.Errorf("invalid key check status: %s", status)
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	var res sql.Result
	var err error
	if status == "dead" {
		// A credential may be sold between the checker snapshot and this update.
		// Confirmed 403 must still mark it dead while retaining user_id. Duplicate
		// evidence and rotated-away 'revoked' rows must never be overwritten: a
		// revoked key was deliberately retired, and a 403 on it just confirms the
		// revoke — turning it 'dead' would blur audit history.
		res, err = s.db.Exec(`UPDATE api_keys SET
			status=CASE WHEN status IN ('duplicate','revoked') THEN status ELSE 'dead' END,
			error_msg=?,last_checked=? WHERE id=?`, errMsg, now, id)
	} else {
		// A concurrent purchase changes active -> sold. A successful check must not
		// turn that ownership state back into public active inventory. 'revoked'
		// rows are remotely invalidated during rotation; a stale healthy check must
		// never resurrect one back into sellable inventory.
		res, err = s.db.Exec(`UPDATE api_keys SET
			status=CASE
				WHEN status IN ('sold','duplicate','revoked') THEN status
				WHEN status='dead' AND COALESCE(pool_id,'')<>'' AND NOT EXISTS (
					SELECT 1 FROM pool WHERE pool.id=api_keys.pool_id AND pool.status='active'
				) THEN status
				ELSE 'active'
			END,
			error_msg=?,last_checked=? WHERE id=?`, errMsg, now, id)
	}
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdateKeyCheckMetadata(id, errMsg string) error {
	now := time.Now().Format("2006-01-02 15:04:05")
	_, err := s.db.Exec("UPDATE api_keys SET error_msg=?,last_checked=? WHERE id=?", errMsg, now, id)
	return err
}

func (s *Store) UpdateKeyStatusKeepSold(id, checkResult, errMsg string) error {
	now := time.Now().Format("2006-01-02 15:04:05")
	if checkResult == "dead" {
		// Ownership is stored in user_id, so changing a delivered Key to dead
		// does not lose its owner and prevents the user API from showing a
		// confirmed-dead credential as active.
		_, err := s.db.Exec("UPDATE api_keys SET status='dead',error_msg=?,last_checked=? WHERE id=? AND status='sold'", errMsg, now, id)
		return err
	}
	_, err := s.db.Exec("UPDATE api_keys SET error_msg=?,last_checked=? WHERE id=?", errMsg, now, id)
	return err
}

func (s *Store) DeleteKey(id string) error {
	res, err := s.db.Exec(`DELETE FROM api_keys
		WHERE id=? AND (user_id='' OR user_id IS NULL) AND status<>'sold' AND COALESCE(purchase_order_id,'')=''`, id)
	if err != nil {
		return err
	}
	changed, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 1 {
		return nil
	}

	var exists int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE id=?", id).Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		return sql.ErrNoRows
	}
	return fmt.Errorf("已分配或关联订单的 Key 不能删除")
}

func (s *Store) GetSoldKeys() ([]APIKey, error) {
	rows, err := s.db.Query(
		`SELECT id,user_id,pool_id,key_value,issuer_url,account,password,status,last_checked,error_msg,created_at
		 FROM api_keys WHERE status='sold'`)
	if err != nil {
		return []APIKey{}, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.PoolID, &k.KeyValue, &k.IssuerURL, &k.Account, &k.Password,
			&k.Status, &k.LastChecked, &k.ErrorMsg, &k.CreatedAt); err != nil {
			return []APIKey{}, err
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return []APIKey{}, err
	}
	if out == nil {
		return []APIKey{}, nil
	}
	return out, nil
}

func (s *Store) GetActiveKeys() ([]APIKey, error) {
	rows, err := s.db.Query(
		`SELECT id,user_id,pool_id,key_value,issuer_url,account,password,status,last_checked,error_msg,created_at
		 FROM api_keys WHERE status IN ('active','sold')`)
	if err != nil {
		return []APIKey{}, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.PoolID, &k.KeyValue, &k.IssuerURL, &k.Account, &k.Password,
			&k.Status, &k.LastChecked, &k.ErrorMsg, &k.CreatedAt); err != nil {
			return []APIKey{}, err
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return []APIKey{}, err
	}
	if out == nil {
		return []APIKey{}, nil
	}
	return out, nil
}

func (s *Store) CountKeysByStatus() (active, dead, total int, err error) {
	if err = s.db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE status IN ('active','sold')").Scan(&active); err != nil {
		return 0, 0, 0, err
	}
	if err = s.db.QueryRow("SELECT COUNT(*) FROM api_keys WHERE status='dead'").Scan(&dead); err != nil {
		return 0, 0, 0, err
	}
	if err = s.db.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&total); err != nil {
		return 0, 0, 0, err
	}
	return active, dead, total, nil
}

// ── Settings ──────────────────────────────────────────────────────

func (s *Store) Get(key string) string {
	var v string
	err := s.db.QueryRow("SELECT value FROM settings WHERE key=?", key).Scan(&v)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Printf("[数据库] 读取设置 %q 失败: %v", key, err)
	}
	return v
}

func (s *Store) IntSetting(key string, fallback, minValue, maxValue int) int {
	raw := strings.TrimSpace(s.Get(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < minValue || v > maxValue {
		log.Printf("[配置告警] %s=%q 无效，使用默认值 %d（允许范围 %d-%d）", key, raw, fallback, minValue, maxValue)
		return fallback
	}
	return v
}

func (s *Store) Set(key, val string) error {
	_, err := s.db.Exec("INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)", key, val)
	return err
}

func (s *Store) SetSettings(values map[string]string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for key, value := range values {
		if _, err := tx.Exec("INSERT OR REPLACE INTO settings (key,value) VALUES (?,?)", key, value); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) AllSettings() (map[string]string, error) {
	m := map[string]string{}
	rows, err := s.db.Query("SELECT key,value FROM settings")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return m, nil
}

func (s *Store) AllowWebhookTest(id string) bool {
	s.webhookMu.Lock()
	defer s.webhookMu.Unlock()
	now := time.Now()
	if last, ok := s.webhookLast[id]; ok && now.Sub(last) < 10*time.Second {
		return false
	}
	s.webhookLast[id] = now
	return true
}

// ── Dashboard ─────────────────────────────────────────────────────

func (s *Store) Dashboard() (map[string]interface{}, error) {
	active, dead, total, err := s.CountKeysByStatus()
	if err != nil {
		return nil, err
	}
	var pt, pa, uc int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM pool").Scan(&pt); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow("SELECT COUNT(*) FROM pool WHERE status='active'").Scan(&pa); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow("SELECT COUNT(*) FROM users WHERE is_admin=0").Scan(&uc); err != nil {
		return nil, err
	}
	return map[string]interface{}{
		"keys_active": active, "keys_dead": dead, "keys_total": total,
		"pool_total": pt, "pool_active": pa, "user_count": uc,
	}, nil
}

// ── Gen Logs ──────────────────────────────────────────────────────

func (s *Store) CreateGenLog(userID, poolID string, count int) (string, error) {
	id := idgen.ID()
	if _, err := s.db.Exec("INSERT INTO gen_logs (id,user_id,pool_id,count) VALUES (?,?,?,?)", id, userID, poolID, count); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Store) UpdateGenLog(id, status, output string) error {
	_, err := s.db.Exec("UPDATE gen_logs SET status=?,output=? WHERE id=?", status, output, id)
	if err != nil {
		log.Printf("[开号日志] 更新日志 %s 失败: %v", id, err)
	}
	return err
}

func (s *Store) AddSysLog(ip, userID, action string) error {
	_, err := s.db.Exec("INSERT INTO sys_logs (id,ip,user_id,action) VALUES (?,?,?,?)", idgen.ID(), ip, userID, action)
	if err != nil {
		log.Printf("[系统日志] 写入失败: %v", err)
	}
	return err
}

func (s *Store) ListSysLogs() ([]SysLog, error) {
	rows, err := s.db.Query("SELECT id,ip,user_id,action,created_at FROM sys_logs ORDER BY created_at DESC LIMIT 100")
	if err != nil {
		return []SysLog{}, err
	}
	defer rows.Close()
	var out []SysLog
	for rows.Next() {
		var l SysLog
		if err := rows.Scan(&l.ID, &l.IP, &l.UserID, &l.Action, &l.CreatedAt); err != nil {
			return []SysLog{}, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return []SysLog{}, err
	}
	if out == nil {
		return []SysLog{}, nil
	}
	return out, nil
}

func (s *Store) ListPurchaseOrders() ([]PurchaseOrder, error) {
	rows, err := s.db.Query(`SELECT o.client_order_id,o.user_id,COALESCE(u.name,''),o.ip,
		o.requested_count,o.purchased_count,o.created_at
		FROM purchase_orders o LEFT JOIN users u ON o.user_id=u.id
		ORDER BY o.created_at DESC LIMIT 200`)
	if err != nil {
		return []PurchaseOrder{}, err
	}
	defer rows.Close()
	var out []PurchaseOrder
	for rows.Next() {
		var order PurchaseOrder
		if err := rows.Scan(&order.ClientOrderID, &order.UserID, &order.UserName, &order.IP,
			&order.Requested, &order.Purchased, &order.CreatedAt); err != nil {
			return []PurchaseOrder{}, err
		}
		out = append(out, order)
	}
	if out == nil {
		return []PurchaseOrder{}, nil
	}
	return out, rows.Err()
}

func (s *Store) ListPurchaseOrdersByUser(userID string) ([]PurchaseOrder, error) {
	rows, err := s.db.Query(`SELECT o.client_order_id,o.user_id,COALESCE(u.name,''),o.ip,
		o.requested_count,o.purchased_count,o.created_at
		FROM purchase_orders o LEFT JOIN users u ON o.user_id=u.id
		WHERE o.user_id=? ORDER BY o.created_at DESC LIMIT 50`, userID)
	if err != nil {
		return []PurchaseOrder{}, err
	}
	defer rows.Close()
	var out []PurchaseOrder
	for rows.Next() {
		var order PurchaseOrder
		if err := rows.Scan(&order.ClientOrderID, &order.UserID, &order.UserName, &order.IP,
			&order.Requested, &order.Purchased, &order.CreatedAt); err != nil {
			return []PurchaseOrder{}, err
		}
		out = append(out, order)
	}
	if out == nil {
		return []PurchaseOrder{}, nil
	}
	return out, rows.Err()
}

func (s *Store) CleanStaleGenLogs() error {
	res, err := s.db.Exec("UPDATE gen_logs SET status='error', output=output||char(10)||'(服务重启，标记为失败)' WHERE status='running'")
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n > 0 {
		log.Printf("已清理 %d 条孤立的 running 日志", n)
	}
	return nil
}

func (s *Store) ListGenLogs() ([]GenLog, error) {
	rows, err := s.db.Query("SELECT id,user_id,pool_id,count,status,output,created_at FROM gen_logs ORDER BY created_at DESC LIMIT 50")
	if err != nil {
		return []GenLog{}, err
	}
	defer rows.Close()
	var out []GenLog
	for rows.Next() {
		var g GenLog
		if err := rows.Scan(&g.ID, &g.UserID, &g.PoolID, &g.Count, &g.Status, &g.Output, &g.CreatedAt); err != nil {
			return []GenLog{}, err
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return []GenLog{}, err
	}
	if out == nil {
		return []GenLog{}, nil
	}
	return out, nil
}

// ── Distribution ──────────────────────────────────────────────────

func (s *Store) GetUnassignedActiveKeys() ([]APIKey, error) {
	rows, err := s.db.Query(
		`SELECT id,user_id,pool_id,key_value,issuer_url,account,password,status,last_checked,error_msg,created_at
		 FROM api_keys WHERE (user_id='' OR user_id IS NULL) AND status='active' ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.PoolID, &k.KeyValue, &k.IssuerURL, &k.Account, &k.Password,
			&k.Status, &k.LastChecked, &k.ErrorMsg, &k.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
