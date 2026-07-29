package api

import (
	"net/http"
	"strconv"

	"kiro-manager/internal/store"
)

// 管理端所有列表接口统一的分页出入参。
//
// 入参：?page=1&page_size=50（page_size 上限见 store.MaxPageSize）
// 出参：{"items":[...],"total":123,"page":1,"page_size":50,"pages":3}
//
// 之所以统一成对象而不是继续返回裸数组：前端要渲染页码就必须知道总数，
// 而总数只有服务端算得准——过去是把整表发给浏览器让它自己数，6870 个 Key
// 就是 7MB 的 JSON，页面直接卡死。

// pageParams 解析并夹紧分页参数。
func pageParams(r *http.Request) store.Page {
	query := r.URL.Query()
	page, _ := strconv.Atoi(query.Get("page"))
	size, _ := strconv.Atoi(query.Get("page_size"))
	return store.NormalizePage(page, size)
}

// paged 组装统一的分页响应体。items 必须是已经取好的当前页数据。
func paged(items interface{}, total int, p store.Page) map[string]interface{} {
	pages := 0
	if p.Size > 0 {
		pages = (total + p.Size - 1) / p.Size
	}
	return map[string]interface{}{
		"items":     items,
		"total":     total,
		"page":      p.Page,
		"page_size": p.Size,
		"pages":     pages,
	}
}
