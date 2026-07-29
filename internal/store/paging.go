package store

import "strings"

// 列表接口统一的分页约定。管理端过去把整表下发给浏览器，再在前端切片，
// 6870 个 Key 就是 7MB 的 JSON；这里把分页、过滤和「不显示的字段不下发」
// 一起收到 SQL 里，浏览器每页只拿几十 KB。

const (
	// DefaultPageSize 是各列表页不传 page_size 时的默认值。
	DefaultPageSize = 20
	// MaxPageSize 挡住 page_size=999999 这类把分页架空的请求。
	MaxPageSize = 500
)

// Page 描述一次分页查询的入参。
type Page struct {
	Page int // 从 1 开始
	Size int
}

// NormalizePage 把外部传入的页码和页大小夹到合法区间。
func NormalizePage(page, size int) Page {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = DefaultPageSize
	}
	if size > MaxPageSize {
		size = MaxPageSize
	}
	return Page{Page: page, Size: size}
}

// Offset 返回 SQL 的 OFFSET。
func (p Page) Offset() int { return (p.Page - 1) * p.Size }

// KeyFilter 是 Key 列表的服务端过滤条件。过去这些过滤在前端做，意味着
// 必须先把全表拉到浏览器；下沉到 SQL 后每页只查需要的那几十行。
type KeyFilter struct {
	Status string // active / dead / sold / revoked，空表示不限
	PoolID string
	UserID string
	Search string // 匹配账号或 Key 值的片段
}

// where 拼出过滤条件与参数。表别名固定为 k。
func (f KeyFilter) where() (string, []interface{}) {
	var conds []string
	var args []interface{}
	if f.Status != "" {
		conds = append(conds, "k.status=?")
		args = append(args, f.Status)
	}
	if f.PoolID != "" {
		conds = append(conds, "k.pool_id=?")
		args = append(args, f.PoolID)
	}
	if f.UserID != "" {
		conds = append(conds, "k.user_id=?")
		args = append(args, f.UserID)
	}
	if search := strings.TrimSpace(f.Search); search != "" {
		conds = append(conds, "(k.account LIKE ? OR k.key_value LIKE ?)")
		like := "%" + search + "%"
		args = append(args, like, like)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}
