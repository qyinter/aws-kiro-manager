package store

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"hash/fnv"
	"kiro-manager/internal/idgen"
	"strings"
	"time"
)

// 兑换码：管理员批量创建「X 张、每张 Y 额度」的码，用户自助兑换后额度直接
// 加到 users.max_quota（余额）上。每张码只能兑换一次，创建人和使用人都会
// 落库，并且创建 / 兑换 / 删除都会写系统操作日志。

const (
	redeemCodePrefix   = "KM"
	redeemCodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // 32 个字符，去掉易混淆的 I O 0 1
	redeemCodeBodyLen  = 15                                 // 32^15 ≈ 2^75，足够抗猜测
	redeemCodeGroupLen = 5
	MaxRedeemBatch     = 500
	MaxRedeemQuota     = 1000000
	MaxRedeemNoteLen   = 200
	RedeemListLimit    = 500
	// redeemLockShards 是兑换幂等锁的分片数。64 把锁足以让并发兑换不同码的
	// 请求基本不排队，内存占用又可以忽略。
	redeemLockShards = 64
)

var (
	ErrRedeemCodeNotFound = errors.New("兑换码不存在")
	ErrRedeemCodeUsed     = errors.New("兑换码已被使用")
)

type RedeemCode struct {
	ID            string `json:"id"`
	Code          string `json:"code"`
	Quota         int    `json:"quota"`
	BatchID       string `json:"batch_id"`
	Note          string `json:"note"`
	CreatedBy     string `json:"created_by"`
	CreatedByName string `json:"created_by_name"`
	UsedBy        string `json:"used_by"`
	UsedByName    string `json:"used_by_name"`
	UsedAt        string `json:"used_at"`
	CreatedAt     string `json:"created_at"`
	Status        string `json:"status"` // unused / used
}

type RedeemResult struct {
	Code          string `json:"code"`
	Quota         int    `json:"quota"`
	PreviousQuota int    `json:"previous_quota"`
	Balance       int    `json:"balance"`
	CreatedByName string `json:"created_by_name"`
	RedeemedAt    string `json:"redeemed_at"`
	// Replayed 表示这次请求是同一个人对同一张码的重复提交（重试 / 双击 /
	// 并发），结果是首次兑换的回放，本次没有再加额度。
	Replayed bool `json:"replayed"`
}

// ensureRedeemSchema 由 migrate() 调用，兼容老库（表不存在时新建）。
func (s *Store) ensureRedeemSchema() error {
	// created_by_name / used_by_name 是刻意反范式的快照：即使创建人或使用人
	// 之后被删号，兑换码上「是谁创建的、是谁用掉的」这条审计信息仍然完整。
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS redeem_codes (
		id TEXT PRIMARY KEY,
		code TEXT NOT NULL UNIQUE,
		quota INTEGER NOT NULL,
		batch_id TEXT NOT NULL DEFAULT '',
		note TEXT NOT NULL DEFAULT '',
		created_by TEXT NOT NULL DEFAULT '',
		created_by_name TEXT NOT NULL DEFAULT '',
		used_by TEXT NOT NULL DEFAULT '',
		used_by_name TEXT NOT NULL DEFAULT '',
		used_at TEXT NOT NULL DEFAULT '',
		created_at TEXT DEFAULT (datetime('now','localtime'))
	)`); err != nil {
		return fmt.Errorf("create redeem_codes: %w", err)
	}
	for _, statement := range []string{
		"CREATE INDEX IF NOT EXISTS idx_redeem_codes_created ON redeem_codes(created_at DESC)",
		"CREATE INDEX IF NOT EXISTS idx_redeem_codes_batch ON redeem_codes(batch_id)",
		"CREATE INDEX IF NOT EXISTS idx_redeem_codes_used ON redeem_codes(used_at)",
	} {
		if _, err := s.db.Exec(statement); err != nil {
			return fmt.Errorf("create redeem index: %w", err)
		}
	}
	return nil
}

// genRedeemCode 生成 KM-XXXXX-XXXXX-XXXXX 形式的兑换码。字母表长度 32 整除
// 256，因此按字节取模仍是均匀分布。
func genRedeemCode() (string, error) {
	raw := make([]byte, redeemCodeBodyLen)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("生成兑换码随机数失败: %w", err)
	}
	body := make([]byte, redeemCodeBodyLen)
	for i, v := range raw {
		body[i] = redeemCodeAlphabet[int(v)%len(redeemCodeAlphabet)]
	}
	return formatRedeemCode(string(body)), nil
}

func formatRedeemCode(body string) string {
	groups := make([]string, 0, redeemCodeBodyLen/redeemCodeGroupLen+1)
	groups = append(groups, redeemCodePrefix)
	for i := 0; i < len(body); i += redeemCodeGroupLen {
		groups = append(groups, body[i:i+redeemCodeGroupLen])
	}
	return strings.Join(groups, "-")
}

// normalizeRedeemCode 把用户粘贴的各种写法（小写、带空格、少了连字符、带或
// 不带前缀）还原成入库时的标准形态；无法还原时返回空串表示格式非法。
func NormalizeRedeemCode(raw string) string {
	var builder strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if strings.ContainsRune(redeemCodeAlphabet, r) {
			builder.WriteRune(r)
		}
	}
	// 前缀 KM 的两个字母也在字母表内，会被上面一并保留，这里再剥掉。
	body := builder.String()
	if len(body) == len(redeemCodePrefix)+redeemCodeBodyLen && strings.HasPrefix(body, redeemCodePrefix) {
		body = body[len(redeemCodePrefix):]
	}
	if len(body) != redeemCodeBodyLen {
		return ""
	}
	return formatRedeemCode(body)
}

func redeemStatus(usedAt string) string {
	if strings.TrimSpace(usedAt) == "" {
		return "unused"
	}
	return "used"
}

// UserNameByID 取用户名用于日志与快照；用户不存在时返回空串，调用方自行降级。
func (s *Store) UserNameByID(id string) string {
	var name string
	if err := s.db.QueryRow("SELECT name FROM users WHERE id=?", id).Scan(&name); err != nil {
		return ""
	}
	return name
}

// CreateRedeemCodes 一次性创建 count 张、每张 quota 额度的兑换码，整批在同一
// 个事务里写入：要么全部成功，要么一张都不留。返回值同时给出批次号。
func (s *Store) CreateRedeemCodes(count, quota int, note, creatorID, creatorName string) ([]RedeemCode, string, error) {
	batchID := idgen.ID()[:12]
	now := time.Now().Format("2006-01-02 15:04:05")

	tx, err := s.db.Begin()
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()

	out := make([]RedeemCode, 0, count)
	for i := 0; i < count; i++ {
		inserted := false
		// INSERT OR IGNORE + RowsAffected 让「撞码」不依赖驱动的错误文案：
		// 命中唯一约束时插入 0 行，换一个随机码重试即可。
		for attempt := 0; attempt < 8 && !inserted; attempt++ {
			code, err := genRedeemCode()
			if err != nil {
				return nil, "", err
			}
			id := idgen.ID()
			res, err := tx.Exec(`INSERT OR IGNORE INTO redeem_codes
				(id,code,quota,batch_id,note,created_by,created_by_name,created_at)
				VALUES (?,?,?,?,?,?,?,?)`,
				id, code, quota, batchID, note, creatorID, creatorName, now)
			if err != nil {
				return nil, "", err
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return nil, "", err
			}
			if affected == 0 {
				continue
			}
			out = append(out, RedeemCode{
				ID: id, Code: code, Quota: quota, BatchID: batchID, Note: note,
				CreatedBy: creatorID, CreatedByName: creatorName,
				CreatedAt: now, Status: "unused",
			})
			inserted = true
		}
		if !inserted {
			return nil, "", fmt.Errorf("生成兑换码连续重复，请重试")
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	return out, batchID, nil
}

func (s *Store) ListRedeemCodes(status, batchID string, limit int) ([]RedeemCode, error) {
	if limit <= 0 || limit > RedeemListLimit {
		limit = RedeemListLimit
	}
	query := `SELECT id,code,quota,batch_id,note,created_by,created_by_name,
		used_by,used_by_name,used_at,COALESCE(created_at,'')
		FROM redeem_codes WHERE 1=1`
	args := []interface{}{}
	switch status {
	case "unused":
		query += " AND used_at=''"
	case "used":
		query += " AND used_at<>''"
	}
	if batchID != "" {
		query += " AND batch_id=?"
		args = append(args, batchID)
	}
	query += " ORDER BY created_at DESC, rowid DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return []RedeemCode{}, err
	}
	defer rows.Close()
	out := []RedeemCode{}
	for rows.Next() {
		var c RedeemCode
		if err := rows.Scan(&c.ID, &c.Code, &c.Quota, &c.BatchID, &c.Note, &c.CreatedBy,
			&c.CreatedByName, &c.UsedBy, &c.UsedByName, &c.UsedAt, &c.CreatedAt); err != nil {
			return []RedeemCode{}, err
		}
		c.Status = redeemStatus(c.UsedAt)
		out = append(out, c)
	}
	return out, rows.Err()
}

// RedeemStats 供管理页顶部汇总用；未使用额度即「还欠用户多少余额」。
func (s *Store) RedeemStats() (map[string]int, error) {
	var total, used, unused, unusedQuota, usedQuota int
	err := s.db.QueryRow(`SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN used_at<>'' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN used_at='' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN used_at='' THEN quota ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN used_at<>'' THEN quota ELSE 0 END),0)
		FROM redeem_codes`).Scan(&total, &used, &unused, &unusedQuota, &usedQuota)
	if err != nil {
		return nil, err
	}
	return map[string]int{
		"total": total, "used": used, "unused": unused,
		"unused_quota": unusedQuota, "used_quota": usedQuota,
	}, nil
}

// DeleteRedeemCode 只允许删除未使用的码，已兑换的记录必须留作账目凭证。
func (s *Store) DeleteRedeemCode(id string) (RedeemCode, error) {
	var c RedeemCode
	err := s.db.QueryRow(`DELETE FROM redeem_codes WHERE id=? AND used_at=''
		RETURNING id,code,quota,batch_id,created_by,created_by_name`, id).
		Scan(&c.ID, &c.Code, &c.Quota, &c.BatchID, &c.CreatedBy, &c.CreatedByName)
	if errors.Is(err, sql.ErrNoRows) {
		var usedAt string
		lookupErr := s.db.QueryRow("SELECT used_at FROM redeem_codes WHERE id=?", id).Scan(&usedAt)
		if errors.Is(lookupErr, sql.ErrNoRows) {
			return c, ErrRedeemCodeNotFound
		}
		if lookupErr != nil {
			return c, lookupErr
		}
		return c, ErrRedeemCodeUsed
	}
	if err != nil {
		return c, err
	}
	c.Status = "unused"
	return c, nil
}

// DeleteRedeemCodesResult 汇总一次批量删除的结果：真正删掉了哪些，以及因为
// 已被兑换或已不存在而跳过了多少，好让调用方给出准确的反馈和日志。
type DeleteRedeemCodesResult struct {
	Deleted     []RedeemCode `json:"deleted"`
	Quota       int          `json:"quota"`
	SkippedUsed int          `json:"skipped_used"`
	SkippedGone int          `json:"skipped_gone"`
}

// DeleteRedeemCodes 批量删除未使用的兑换码。整批在同一个事务里处理，选中项里
// 混着已兑换或已被别人删掉的码不会让整批失败——它们只是被跳过并计数，符合
// 「勾一批直接删」的实际用法。
func (s *Store) DeleteRedeemCodes(ids []string) (DeleteRedeemCodesResult, error) {
	var out DeleteRedeemCodesResult
	tx, err := s.db.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}

		var c RedeemCode
		err := tx.QueryRow(`DELETE FROM redeem_codes WHERE id=? AND used_at=''
			RETURNING id,code,quota,batch_id,created_by,created_by_name`, id).
			Scan(&c.ID, &c.Code, &c.Quota, &c.BatchID, &c.CreatedBy, &c.CreatedByName)
		if errors.Is(err, sql.ErrNoRows) {
			// 没删掉只有两种可能：已经被兑换（要留作账目凭证），或者压根不在了。
			var usedAt string
			lookupErr := tx.QueryRow("SELECT used_at FROM redeem_codes WHERE id=?", id).Scan(&usedAt)
			if errors.Is(lookupErr, sql.ErrNoRows) {
				out.SkippedGone++
				continue
			}
			if lookupErr != nil {
				return DeleteRedeemCodesResult{}, lookupErr
			}
			out.SkippedUsed++
			continue
		}
		if err != nil {
			return DeleteRedeemCodesResult{}, err
		}
		c.Status = "unused"
		out.Deleted = append(out.Deleted, c)
		out.Quota += c.Quota
	}
	if err := tx.Commit(); err != nil {
		return DeleteRedeemCodesResult{}, err
	}
	return out, nil
}

// lockRedeemCode 取这张码对应的幂等锁，返回解锁函数。
//
// 锁按 code 哈希分片到定长数组上：同一张码必定落在同一把锁，因此并发兑换在
// 进入数据库之前就被排成队；不同码可能共享一把锁，只是轻微争用，无正确性影响。
// 不用 map[code]*Mutex 是因为兑换接口的入参由外部控制，攻击者刷一批格式合法的
// 假码就能让 map 无限膨胀，而定长数组的内存占用是常量。
//
// 注意这把锁只是快车道：它省掉大量必然失败的事务，但正确性不依赖它。真正的
// 互斥是 UPDATE ... WHERE used_at=” 配合 RowsAffected 判断，即使多进程共用
// 同一个库也成立。
func (s *Store) lockRedeemCode(code string) func() {
	h := fnv.New32a()
	_, _ = h.Write([]byte(code))
	mu := &s.redeemLocks[h.Sum32()%redeemLockShards]
	mu.Lock()
	return mu.Unlock
}

// RedeemForUser 原子地核销一张码并把额度加到用户余额上。
//
// 并发与重试语义：
//   - 同一张码被 N 个请求同时提交，只有一个能核销成功，其余按下面两条处理；
//   - 提交者就是首次兑换的人（重试、双击、客户端重发）→ 幂等返回首次结果，
//     余额不会再加第二次，Replayed 标记为 true；
//   - 提交者是别人 → ErrRedeemCodeUsed。
func (s *Store) RedeemForUser(code, userID, userName string) (*RedeemResult, error) {
	unlock := s.lockRedeemCode(code)
	defer unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var id, usedAt, usedBy, createdByName string
	var quota int
	err = tx.QueryRow(`SELECT id,quota,used_at,used_by,created_by_name
		FROM redeem_codes WHERE code=?`, code).
		Scan(&id, &quota, &usedAt, &usedBy, &createdByName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRedeemCodeNotFound
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(usedAt) != "" {
		return replayedRedeem(tx, code, quota, usedAt, usedBy, userID, createdByName)
	}

	redeemedAt := time.Now().Format("2006-01-02 15:04:05")
	res, err := tx.Exec(`UPDATE redeem_codes SET used_by=?,used_by_name=?,used_at=?
		WHERE id=? AND used_at=''`, userID, userName, redeemedAt, id)
	if err != nil {
		return nil, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if affected != 1 {
		// 上面的分片锁已经挡住了同进程的并发，走到这里说明是另一个进程抢先
		// 核销了同一张码。重新读一次归属，决定是幂等重放还是直接拒绝。
		if err := tx.QueryRow(`SELECT used_at,used_by FROM redeem_codes WHERE id=?`, id).
			Scan(&usedAt, &usedBy); err != nil {
			return nil, err
		}
		return replayedRedeem(tx, code, quota, usedAt, usedBy, userID, createdByName)
	}

	var previous, balance int
	if err := tx.QueryRow("SELECT max_quota FROM users WHERE id=?", userID).Scan(&previous); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(`UPDATE users SET max_quota=max_quota+? WHERE id=?
		RETURNING max_quota`, quota, userID).Scan(&balance); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &RedeemResult{
		Code: code, Quota: quota, PreviousQuota: previous,
		Balance: balance, CreatedByName: createdByName, RedeemedAt: redeemedAt,
	}, nil
}

// replayedRedeem 处理「码已经被兑换过」的分支：本人重提就把首次结果原样回放，
// 别人来提就是已被使用。回放不写库，PreviousQuota 与 Balance 都取当前余额——
// 本次调用确实没有让余额发生任何变化，这么填才是诚实的。
func replayedRedeem(q RowQuerier, code string, quota int, usedAt, usedBy, userID, createdByName string) (*RedeemResult, error) {
	if usedBy != userID || userID == "" {
		return nil, ErrRedeemCodeUsed
	}
	var balance int
	if err := q.QueryRow("SELECT max_quota FROM users WHERE id=?", userID).Scan(&balance); err != nil {
		return nil, err
	}
	return &RedeemResult{
		Code: code, Quota: quota, PreviousQuota: balance, Balance: balance,
		CreatedByName: createdByName, RedeemedAt: usedAt, Replayed: true,
	}, nil
}
