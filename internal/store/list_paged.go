package store

import (
	"encoding/json"
	"fmt"
	"kiro-manager/internal/config"
)

// 分页版列表查询。相比原来的全表返回，这里做三件事：
//   1. LIMIT/OFFSET 只取当前页；
//   2. 过滤下沉到 SQL，不再靠前端拿到全量后自己筛；
//   3. 列表不 SELECT 页面不显示的大字段（登录 session、错误详情、开号输出、
//      母号的模型 JSON），需要时另有详情接口按 id 单取。

// KeyRow 是管理端 Key 列表要用的精简行。刻意不含 session_cookie 与
// error_msg：前者是能远端吊销 Key 的登录凭证，本就不该下发到浏览器；
// 后者在这张表里占了 1.6MB 而表格一个字都不显示。
type KeyRow struct {
	ID         string  `json:"id"`
	UserID     string  `json:"user_id"`
	UserName   string  `json:"user_name"`
	PoolID     string  `json:"pool_id"`
	KeyValue   string  `json:"key_value"`
	Account    string  `json:"account"`
	Status     string  `json:"status"`
	CreatedAt  string  `json:"created_at"`
	AvgPerMin  float64 `json:"avg_per_min"`
	HasSession bool    `json:"has_session"` // 替代下发 session_cookie，仅表示能否远端吊销
}

// ListKeysPage 按过滤条件取一页 Key，同时返回符合条件的总数供前端渲染页码。
func (s *Store) ListKeysPage(f KeyFilter, p Page) ([]KeyRow, int, error) {
	where, args := f.where()

	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM api_keys k"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count keys: %w", err)
	}

	query := `SELECT k.id,k.user_id,COALESCE(u.name,''),COALESCE(k.pool_id,''),k.key_value,
			COALESCE(k.account,''),k.status,COALESCE(k.created_at,''),COALESCE(k.last_avg_per_min,0),
			CASE WHEN COALESCE(k.session_cookie,'')<>'' THEN 1 ELSE 0 END
		FROM api_keys k LEFT JOIN users u ON k.user_id=u.id` + where +
		` ORDER BY k.created_at DESC, k.id DESC LIMIT ? OFFSET ?`
	rows, err := s.db.Query(query, append(args, p.Size, p.Offset())...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []KeyRow{}
	for rows.Next() {
		var k KeyRow
		var hasSession int
		if err := rows.Scan(&k.ID, &k.UserID, &k.UserName, &k.PoolID, &k.KeyValue,
			&k.Account, &k.Status, &k.CreatedAt, &k.AvgPerMin, &hasSession); err != nil {
			return nil, 0, err
		}
		k.HasSession = hasSession == 1
		out = append(out, k)
	}
	return out, total, rows.Err()
}

// ExportKeyValues 按当前过滤条件导出 Key 明文。导出天然要跨页，所以单独走这条
// 只取一列的查询，而不是让前端为了导出去把整表分页拉回来。
func (s *Store) ExportKeyValues(f KeyFilter, limit int) ([]string, error) {
	where, args := f.where()
	if limit <= 0 {
		limit = 100000
	}
	rows, err := s.db.Query(`SELECT k.key_value FROM api_keys k`+where+
		` ORDER BY k.created_at DESC, k.id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// GenLogRow 是开号日志的列表行：只带一小段输出预览，完整输出按 id 单取。
// 线上一条开号日志的 output 能到 118KB，54 条就是 4MB，而列表只展示前 200 字符。
type GenLogRow struct {
	ID         string `json:"id"`
	UserID     string `json:"user_id"`
	PoolID     string `json:"pool_id"`
	Count      int    `json:"count"`
	Status     string `json:"status"`
	Preview    string `json:"preview"`
	OutputSize int    `json:"output_size"`
	CreatedAt  string `json:"created_at"`
}

// genLogPreviewBytes 是列表里附带的输出预览长度，够前端显示摘要即可。
const genLogPreviewBytes = 300

func (s *Store) ListGenLogsPage(p Page) ([]GenLogRow, int, error) {
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM gen_logs").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count gen logs: %w", err)
	}
	rows, err := s.db.Query(`SELECT id,COALESCE(user_id,''),COALESCE(pool_id,''),COALESCE(count,0),
			COALESCE(status,''),SUBSTR(COALESCE(output,''),1,?),LENGTH(COALESCE(output,'')),COALESCE(created_at,'')
		FROM gen_logs ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`,
		genLogPreviewBytes, p.Size, p.Offset())
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []GenLogRow{}
	for rows.Next() {
		var g GenLogRow
		if err := rows.Scan(&g.ID, &g.UserID, &g.PoolID, &g.Count, &g.Status,
			&g.Preview, &g.OutputSize, &g.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, g)
	}
	return out, total, rows.Err()
}

// GenLogOutput 取单条开号日志的完整输出，供前端「展开」时按需拉取。
func (s *Store) GenLogOutput(id string) (string, error) {
	var output string
	err := s.db.QueryRow("SELECT COALESCE(output,'') FROM gen_logs WHERE id=?", id).Scan(&output)
	return output, err
}

func (s *Store) ListSysLogsPage(p Page) ([]SysLog, int, error) {
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM sys_logs").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count sys logs: %w", err)
	}
	rows, err := s.db.Query(`SELECT id,ip,user_id,action,created_at FROM sys_logs
		ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`, p.Size, p.Offset())
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []SysLog{}
	for rows.Next() {
		var l SysLog
		if err := rows.Scan(&l.ID, &l.IP, &l.UserID, &l.Action, &l.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, l)
	}
	return out, total, rows.Err()
}

func (s *Store) ListPurchaseOrdersPage(p Page) ([]PurchaseOrder, int, error) {
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM purchase_orders").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count purchase orders: %w", err)
	}
	rows, err := s.db.Query(`SELECT o.client_order_id,o.user_id,COALESCE(u.name,''),o.ip,
			o.requested_count,o.purchased_count,o.created_at
		FROM purchase_orders o LEFT JOIN users u ON o.user_id=u.id
		ORDER BY o.created_at DESC, o.rowid DESC LIMIT ? OFFSET ?`, p.Size, p.Offset())
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []PurchaseOrder{}
	for rows.Next() {
		var o PurchaseOrder
		if err := rows.Scan(&o.ClientOrderID, &o.UserID, &o.UserName, &o.IP,
			&o.Requested, &o.Purchased, &o.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, o)
	}
	return out, total, rows.Err()
}

func (s *Store) ListUsersPage(p Page) ([]User, int, error) {
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM users").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count users: %w", err)
	}
	rows, err := s.db.Query(`SELECT id,name,secret_key,is_admin,min_purchase,max_purchase,
			max_quota,used_quota,COALESCE(reserved,0),webhook_url,created_at
		FROM users ORDER BY created_at LIMIT ? OFFSET ?`, p.Size, p.Offset())
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		var admin int
		if err := rows.Scan(&u.ID, &u.Name, &u.SecretKey, &admin, &u.MinPurchase, &u.MaxPurchase,
			&u.MaxQuota, &u.UsedQuota, &u.Reserved, &u.WebhookURL, &u.CreatedAt); err != nil {
			return nil, 0, err
		}
		u.IsAdmin = admin == 1
		out = append(out, u)
	}
	return out, total, rows.Err()
}

// PoolRow 是母号列表行。metadata 是完整的模型 JSON，线上 66 个母号加起来
// 540KB，而表格只显示「N 个模型」，所以列表只给数量，点开详情再单取。
type PoolRow struct {
	ID         string `json:"id"`
	AccessKey  string `json:"access_key"`
	SecretKey  string `json:"secret_key"`
	Region     string `json:"region"`
	Status     string `json:"status"`
	Note       string `json:"note"`
	GenMode    string `json:"gen_mode"`
	QuotaInfo  string `json:"quota_info"`
	ModelCount int    `json:"model_count"`
	// ActiveKeys 是该母号名下仍存活的 Key 数。带在列表里，前端判断「这个母号
	// 还在供货吗」就不用再逐个母号发一次请求去数。
	ActiveKeys int    `json:"active_keys"`
	CreatedAt  string `json:"created_at"`
}

func (s *Store) ListPoolPage(p Page) ([]PoolRow, int, error) {
	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM pool").Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count pool: %w", err)
	}
	// 存活 Key 数用一次聚合子查询带出来，避免前端为了判断母号是否还在供货
	// 而按母号逐个发请求（N+1）。
	rows, err := s.db.Query(`SELECT p.id,p.access_key,p.secret_key,p.region,p.status,COALESCE(p.note,''),
			COALESCE(p.gen_mode,'group'),COALESCE(p.quota_info,''),COALESCE(p.metadata,''),p.created_at,COALESCE(live.cnt,0)
		FROM pool p
		LEFT JOIN (
			SELECT pool_id, COUNT(*) AS cnt FROM api_keys WHERE status='active' GROUP BY pool_id
		) live ON live.pool_id = p.id
		ORDER BY p.created_at DESC LIMIT ? OFFSET ?`, p.Size, p.Offset())
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []PoolRow{}
	for rows.Next() {
		var e PoolRow
		var metadata string
		if err := rows.Scan(&e.ID, &e.AccessKey, &e.SecretKey, &e.Region, &e.Status,
			&e.Note, &e.GenMode, &e.QuotaInfo, &metadata, &e.CreatedAt, &e.ActiveKeys); err != nil {
			return nil, 0, err
		}
		e.GenMode = config.NormalizeGenMode(e.GenMode)
		e.ModelCount = countModels(metadata)
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// countModels 数一下母号的模型数量。解析失败按 0 处理——这一列只是展示，
// 不值得让整个列表接口失败。
func countModels(metadata string) int {
	if metadata == "" {
		return 0
	}
	var models []interface{}
	if err := json.Unmarshal([]byte(metadata), &models); err != nil {
		return 0
	}
	return len(models)
}

// PoolMetadata 取单个母号的模型 JSON，供前端点开「N 个模型」时按需拉取。
func (s *Store) PoolMetadata(id string) (string, error) {
	var metadata string
	err := s.db.QueryRow("SELECT COALESCE(metadata,'') FROM pool WHERE id=?", id).Scan(&metadata)
	return metadata, err
}

// ListRedeemCodesPage 是 ListRedeemCodes 的分页版，额外返回总数。
func (s *Store) ListRedeemCodesPage(status, batchID string, p Page) ([]RedeemCode, int, error) {
	countQuery := "SELECT COUNT(*) FROM redeem_codes WHERE 1=1"
	listQuery := `SELECT id,code,quota,batch_id,note,created_by,created_by_name,
			used_by,used_by_name,used_at,COALESCE(created_at,'')
		FROM redeem_codes WHERE 1=1`
	args := []interface{}{}
	switch status {
	case "unused":
		countQuery += " AND used_at=''"
		listQuery += " AND used_at=''"
	case "used":
		countQuery += " AND used_at<>''"
		listQuery += " AND used_at<>''"
	}
	if batchID != "" {
		countQuery += " AND batch_id=?"
		listQuery += " AND batch_id=?"
		args = append(args, batchID)
	}

	var total int
	if err := s.db.QueryRow(countQuery, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count redeem codes: %w", err)
	}
	listQuery += " ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?"
	rows, err := s.db.Query(listQuery, append(args, p.Size, p.Offset())...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []RedeemCode{}
	for rows.Next() {
		var c RedeemCode
		if err := rows.Scan(&c.ID, &c.Code, &c.Quota, &c.BatchID, &c.Note, &c.CreatedBy,
			&c.CreatedByName, &c.UsedBy, &c.UsedByName, &c.UsedAt, &c.CreatedAt); err != nil {
			return nil, 0, err
		}
		c.Status = redeemStatus(c.UsedAt)
		out = append(out, c)
	}
	return out, total, rows.Err()
}
