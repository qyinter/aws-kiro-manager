package api

// 本文件是 HTTP 层的唯一入口：所有路由集中在 Routes 中注册，main 只负责
// 组装依赖与启动服务器。

import (
	"net/http"
	"strings"
	"time"

	"kiro-manager/internal/checker"
	"kiro-manager/internal/store"
	"kiro-manager/internal/usage"
	"kiro-manager/internal/web"
)

// serverStart 用于 /api/status 里的运行时长统计。
var serverStart = time.Now()

// SecurityHeaders 给所有响应加固定的安全响应头。仪表盘是单文件内嵌 HTML，
// 因此仍需放行 inline script/style，其余外部来源一律禁止。
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		// The dashboard is a single embedded HTML file and therefore still needs
		// inline script/style permissions. All external script, style, image and
		// network origins remain blocked; API and live-log connections are same-origin.
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// API responses may contain user keys, account passwords or admin
			// settings and must not be persisted by browsers or reverse proxies.
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

// Routes 注册全部 HTTP 路由。除登录与实时日志外，所有接口都经过 withAuth 鉴权。
func Routes(mux *http.ServeMux, s *store.Store, ck *checker.Checker, um *usage.Monitor) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(web.IndexHTML)
	})

	mux.HandleFunc("POST /api/login", hLogin(s))

	a := func(h http.HandlerFunc) http.HandlerFunc { return withAuth(s, h) }

	mux.HandleFunc("GET /api/dashboard", a(hDashboard(s)))
	mux.HandleFunc("GET /api/pool", a(hListPool(s)))
	mux.HandleFunc("POST /api/pool", a(hAddPool(s)))
	mux.HandleFunc("DELETE /api/pool/{id}", a(hDeletePool(s)))
	mux.HandleFunc("PATCH /api/pool/{id}", a(hPatchPool(s)))
	mux.HandleFunc("POST /api/pool/{id}/quota", a(hCheckPoolQuota(s)))
	mux.HandleFunc("POST /api/pool/{id}/overage", a(hPoolOverage(s)))
	mux.HandleFunc("GET /api/pool/{id}/models", a(hPoolModels(s)))
	mux.HandleFunc("GET /api/pool/{id}/metrics", a(hPoolMetrics(s)))
	mux.HandleFunc("GET /api/pool/{id}/reservations", a(hPoolReservations(s)))
	mux.HandleFunc("PUT /api/pool/{id}/metadata", a(hUpdatePoolMetadata(s)))
	mux.HandleFunc("GET /api/users", a(hListUsers(s)))
	mux.HandleFunc("GET /api/users/stats", a(hUserTotals(s)))
	mux.HandleFunc("POST /api/users", a(hCreateUser(s)))
	mux.HandleFunc("PUT /api/users/{id}", a(hUpdateUser(s)))
	mux.HandleFunc("DELETE /api/users/{id}", a(hDeleteUser(s)))
	mux.HandleFunc("GET /api/keys", a(hListKeys(s, um)))
	mux.HandleFunc("POST /api/keys/import", a(hImportKeys(s)))
	mux.HandleFunc("POST /api/keys/test/{id}", a(hTestKey(s)))
	mux.HandleFunc("POST /api/keys/check", a(hCheckAll(s, ck)))
	mux.HandleFunc("DELETE /api/keys/{id}", a(hDeleteKey(s)))
	mux.HandleFunc("POST /api/keys/revoke/{id}", a(hRevokeKey(s, um)))
	mux.HandleFunc("POST /api/keys/sold", a(hMarkSold(s)))
	mux.HandleFunc("GET /api/keys/export", a(hExportKeys(s)))
	mux.HandleFunc("POST /api/keys/quick-export", a(hQuickExport(s)))
	mux.HandleFunc("POST /api/keys/generate", a(hGenerate(s, ck)))
	mux.HandleFunc("GET /api/keys/usage", a(hKeysUsage(um)))
	mux.HandleFunc("GET /api/my/keys", a(hMyKeys(s)))
	mux.HandleFunc("GET /api/my/keys/usage", a(hMyKeysUsage(um)))
	mux.HandleFunc("GET /api/my/keys/created-at", a(hMyKeysCreatedAt(s)))
	mux.HandleFunc("POST /api/my/purchase", a(hPurchase(s)))
	mux.HandleFunc("GET /api/my/stock", a(hMyStock(s)))
	mux.HandleFunc("GET /api/my/purchase-orders", a(hMyPurchaseOrders(s)))
	mux.HandleFunc("GET /api/my/profile", a(hMyProfile(s)))
	mux.HandleFunc("GET /api/my/gen-logs", a(hMyGenLogs(s)))
	mux.HandleFunc("GET /api/usage/summary", a(hUsageSummary(um)))
	mux.HandleFunc("POST /api/my/redeem", a(hRedeem(s)))
	mux.HandleFunc("GET /api/redeem-codes", a(hListRedeemCodes(s)))
	mux.HandleFunc("POST /api/redeem-codes", a(hCreateRedeemCodes(s)))
	mux.HandleFunc("DELETE /api/redeem-codes/{id}", a(hDeleteRedeemCode(s)))
	mux.HandleFunc("POST /api/redeem-codes/delete", a(hBatchDeleteRedeemCodes(s)))
	mux.HandleFunc("PUT /api/my/webhook", a(hUpdateMyWebhook(s)))
	mux.HandleFunc("POST /api/my/webhook/test", a(hTestMyWebhook(s)))
	mux.HandleFunc("POST /api/users/{id}/webhook/test", a(hTestWebhook(s)))
	mux.HandleFunc("GET /api/status", a(hStatus(s)))
	mux.HandleFunc("GET /api/settings", a(hGetSettings(s)))
	mux.HandleFunc("PUT /api/settings", a(hPutSettings(s)))
	mux.HandleFunc("GET /api/gen-logs", a(hGenLogs(s)))
	mux.HandleFunc("GET /api/gen-logs/{id}", a(hGenLogOutput(s)))
	mux.HandleFunc("GET /api/live-log", hLiveLog(s))
	mux.HandleFunc("GET /api/sys-logs", a(hSysLogs(s)))
	mux.HandleFunc("GET /api/webhook-logs", a(hWebhookLogs(s)))
	mux.HandleFunc("GET /api/purchase-orders", a(hPurchaseOrders(s)))

}
