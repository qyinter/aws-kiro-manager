package store

// 汇总统计。列表分页之后，表尾那种「把当前页加一加」的合计已经不成立了——
// 一页只有 20 行，加出来的数字会被误读成全体。汇总必须由数据库整表算。

// UserTotals 是全体用户的余额账目汇总，供用户管理页顶部展示。
// 只统计非管理员：管理员的 max_quota 是个占位的大数，混进来会淹没真实数字。
type UserTotals struct {
	Users       int `json:"users"`        // 非管理员用户数
	Balance     int `json:"balance"`      // 未消费余额合计（还欠用户多少 Key）
	UsedQuota   int `json:"used_quota"`   // 已消费额度合计
	Reserved    int `json:"reserved"`     // 预留锁定合计
	MaxPurchase int `json:"max_purchase"` // 每母号最大购入量合计
	WithBalance int `json:"with_balance"` // 还有余额的用户数
	Reservers   int `json:"reservers"`    // 设了预留的用户数
}

// UserTotals 一次算完整表的合计。
func (s *Store) UserTotals() (UserTotals, error) {
	var t UserTotals
	err := s.db.QueryRow(`SELECT
			COUNT(*),
			COALESCE(SUM(max_quota),0),
			COALESCE(SUM(used_quota),0),
			COALESCE(SUM(COALESCE(reserved,0)),0),
			COALESCE(SUM(max_purchase),0),
			COALESCE(SUM(CASE WHEN max_quota>0 THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN COALESCE(reserved,0)>0 THEN 1 ELSE 0 END),0)
		FROM users WHERE is_admin=0`).
		Scan(&t.Users, &t.Balance, &t.UsedQuota, &t.Reserved, &t.MaxPurchase,
			&t.WithBalance, &t.Reservers)
	return t, err
}

// RecentGenLog 是给用户看的开号记录：只有时间、数量和状态，不含输出正文，
// 用户不需要（也不该）看到开号过程里的账号密码等细节。
type RecentGenLog struct {
	CreatedAt string `json:"created_at"`
	Count     int    `json:"count"`
	Status    string `json:"status"`
}

// RecentGenLogs 取最近 n 条开号记录，按时间倒序。
func (s *Store) RecentGenLogs(n int) ([]RecentGenLog, error) {
	if n <= 0 || n > 50 {
		n = 5
	}
	rows, err := s.db.Query(`SELECT COALESCE(created_at,''),COALESCE(count,0),COALESCE(status,'')
		FROM gen_logs ORDER BY created_at DESC, rowid DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RecentGenLog{}
	for rows.Next() {
		var g RecentGenLog
		if err := rows.Scan(&g.CreatedAt, &g.Count, &g.Status); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
