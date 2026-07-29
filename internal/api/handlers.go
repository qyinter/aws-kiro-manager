// Package api 是 HTTP 层：路由、鉴权中间件和所有 handler。
// 它只依赖下层（store / checker / usage / kiro / webhook），不被任何下层依赖，
// 因此业务逻辑的改动不会反向牵动数据层。
package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"kiro-manager/internal/awsx"
	"kiro-manager/internal/checker"
	"kiro-manager/internal/config"
	"kiro-manager/internal/idgen"
	"kiro-manager/internal/kiro"
	"kiro-manager/internal/livelog"
	"kiro-manager/internal/sso"
	"kiro-manager/internal/store"
	"kiro-manager/internal/usage"
	"kiro-manager/internal/webhook"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func J(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func JErr(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

const maxRequestBodyBytes = 1 << 20 // 1 MiB

func readBody(r *http.Request, v interface{}) error {
	if r.Body == nil {
		return io.EOF
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		return err
	}
	if len(b) > maxRequestBodyBytes {
		return fmt.Errorf("request body too large")
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return io.EOF
	}
	return json.Unmarshal(b, v)
}

func withAuth(s *store.Store, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-API-Key")
		if key == "" {
			JErr(w, "unauthorized", 401)
			return
		}
		u, err := s.AuthByKey(key)
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "invalid key", 401)
			return
		}
		if err != nil {
			JErr(w, "authentication service unavailable", 500)
			return
		}
		r.Header.Set("X-UID", u.ID)
		r.Header.Set("X-Admin", strconv.FormatBool(u.IsAdmin))
		h(w, r)
	}
}

func uid(r *http.Request) string { return r.Header.Get("X-UID") }
func admin(r *http.Request) bool { return r.Header.Get("X-Admin") == "true" }
func clientIP(r *http.Request) string {
	remoteText := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remoteText); err == nil {
		remoteText = host
	}
	remoteIP := net.ParseIP(strings.Trim(remoteText, "[]"))

	// Only trust forwarding headers when the immediate peer is a loopback or
	// private reverse proxy. A public client must not be able to forge the IP
	// recorded in purchase and audit logs by sending X-Forwarded-For directly.
	if remoteIP != nil && (remoteIP.IsLoopback() || remoteIP.IsPrivate()) {
		if forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0]); forwarded != "" {
			if ip := net.ParseIP(strings.Trim(forwarded, "[]")); ip != nil {
				return ip.String()
			}
		}
		if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
			if ip := net.ParseIP(strings.Trim(realIP, "[]")); ip != nil {
				return ip.String()
			}
		}
	}
	if remoteIP != nil {
		return remoteIP.String()
	}
	return remoteText
}

func validClientOrderID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func validateSettingValue(key, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	parseInt := func(minValue, maxValue int) (string, error) {
		v, err := strconv.Atoi(trimmed)
		if err != nil || v < minValue || v > maxValue {
			return "", fmt.Errorf("%s 必须在 %d 到 %d 之间", key, minValue, maxValue)
		}
		return strconv.Itoa(v), nil
	}
	noControl := func(v string, maxLen int) error {
		if len(v) > maxLen {
			return fmt.Errorf("%s 过长", key)
		}
		for _, r := range v {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("%s 包含控制字符", key)
			}
		}
		return nil
	}

	switch key {
	case "check_interval":
		return parseInt(1, 86400)
	case "auto_generate_count":
		return parseInt(1, 1000)
	case "apikey_workers":
		return parseInt(1, 100)
	case "auto_generate_pause":
		if trimmed == "" {
			return "", nil
		}
		if _, _, ok := checker.ParsePauseWindow(trimmed); !ok {
			return "", fmt.Errorf("auto_generate_pause 格式为 HH:MM-HH:MM（北京时间，起止不能相同），留空表示不启用")
		}
		return trimmed, nil
	case "auto_check", "auto_generate":
		switch strings.ToLower(trimmed) {
		case "true", "1":
			return "true", nil
		case "false", "0":
			return "false", nil
		default:
			return "", fmt.Errorf("%s 只能为 true 或 false", key)
		}
	case "subscription_tier":
		if trimmed != "20" && trimmed != "40" && trimmed != "100" && trimmed != "200" {
			return "", fmt.Errorf("subscription_tier 只能为 20、40、100 或 200")
		}
		return trimmed, nil
	case "default_region":
		if trimmed == "" || len(trimmed) > 64 {
			return "", fmt.Errorf("default_region 无效")
		}
		for _, r := range trimmed {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return "", fmt.Errorf("default_region 格式无效")
			}
		}
		return trimmed, nil
	case "proxy_port":
		if trimmed == "" {
			return "", nil
		}
		return parseInt(1, 65535)
	case "proxy_host":
		if err := noControl(trimmed, 255); err != nil {
			return "", err
		}
		if strings.ContainsAny(trimmed, "/@?#") {
			return "", fmt.Errorf("proxy_host 只能填写主机名或 IP，不要包含协议、路径或认证信息")
		}
		return trimmed, nil
	case "proxy_username", "proxy_password":
		if err := noControl(value, 1024); err != nil {
			return "", err
		}
		return value, nil
	case "usage_revoke_threshold":
		if trimmed == "" || trimmed == "0" {
			return "0", nil
		}
		f, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || f < 0 || f > 100000 {
			return "", fmt.Errorf("usage_revoke_threshold 必须为 0-100000 的数字")
		}
		return trimmed, nil
	case "yescaptcha_key":
		if err := noControl(trimmed, 4096); err != nil {
			return "", err
		}
		return trimmed, nil
	default:
		return "", fmt.Errorf("不支持的设置项: %s", key)
	}
}

func needAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !admin(r) {
		JErr(w, "admin required", 403)
		return false
	}
	return true
}

// ── Login ─────────────────────────────────────────────────────────

func hLogin(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Key string `json:"key"`
		}
		if readBody(r, &req) != nil || req.Key == "" {
			JErr(w, "key required", 400)
			return
		}
		u, err := s.AuthByKey(req.Key)
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "invalid key", 401)
			return
		}
		if err != nil {
			JErr(w, "authentication service unavailable", 500)
			return
		}
		J(w, u)
	}
}

// ── Dashboard ─────────────────────────────────────────────────────

func hDashboard(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		dashboard, err := s.Dashboard()
		if err != nil {
			JErr(w, "读取仪表盘失败", 500)
			return
		}
		J(w, dashboard)
	}
}

// ── Pool ──────────────────────────────────────────────────────────

func hListPool(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		page := pageParams(r)
		list, total, err := s.ListPoolPage(page)
		if err != nil {
			JErr(w, "查询母号失败", 500)
			return
		}
		J(w, paged(list, total, page))
	}
}

func hAddPool(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			AccessKey string `json:"access_key"`
			SecretKey string `json:"secret_key"`
			Region    string `json:"region"`
			Note      string `json:"note"`
			Batch     string `json:"batch"`
			GenMode   string `json:"gen_mode"`
		}
		if readBody(r, &req) != nil {
			JErr(w, "bad request", 400)
			return
		}
		// 开号模式跟着这一次添加的母号走：单条和批量导入的每一行用同一个模式。
		if req.GenMode != "" && req.GenMode != config.GenModeGroup && req.GenMode != config.GenModeUser {
			JErr(w, "gen_mode 只能为 group 或 user", 400)
			return
		}
		genMode := config.NormalizeGenMode(req.GenMode)

		if req.Batch != "" {
			lines := strings.Split(req.Batch, "\n")
			if len(lines) > 1000 {
				JErr(w, "一次最多导入 1000 个母号", 400)
				return
			}
			var ids []string
			invalid := 0
			failed := 0
			for _, line := range lines {
				p := strings.Fields(strings.TrimSpace(line))
				if len(p) == 0 {
					continue
				}
				if len(p) < 2 {
					invalid++
					continue
				}
				reg := "us-east-1"
				note := ""
				if len(p) >= 3 {
					reg = p[2]
				}
				if len(p) >= 4 {
					note = strings.Join(p[3:], " ")
				}
				if id, err := s.AddPoolMode(p[0], p[1], reg, note, genMode); err == nil {
					ids = append(ids, id)
				} else {
					failed++
				}
			}
			if len(ids) == 0 && failed > 0 {
				JErr(w, "批量导入失败，数据库未写入任何母号", 500)
				return
			}
			J(w, map[string]interface{}{
				"imported": len(ids),
				"invalid":  invalid,
				"failed":   failed,
				"ids":      ids,
			})
			return
		}

		if req.AccessKey == "" || req.SecretKey == "" {
			JErr(w, "access_key and secret_key required", 400)
			return
		}
		id, err := s.AddPoolMode(req.AccessKey, req.SecretKey, req.Region, req.Note, genMode)
		if err != nil {
			JErr(w, err.Error(), 500)
			return
		}
		J(w, map[string]string{"id": id, "gen_mode": genMode})
	}
}

func hDeletePool(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		s.LockPurchase()
		err := s.DeletePool(r.PathValue("id"))
		s.UnlockPurchase()
		if err != nil {
			JErr(w, err.Error(), 409)
			return
		}
		J(w, map[string]string{"ok": "true"})
	}
}

func hPatchPool(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			Status  string `json:"status"`
			GenMode string `json:"gen_mode"`
		}
		if readBody(r, &req) != nil || (req.Status == "" && req.GenMode == "") {
			JErr(w, "bad request", 400)
			return
		}
		if req.Status != "" && req.Status != "active" && req.Status != "disabled" {
			JErr(w, "母号只能手动启用或禁用；exhausted 由检测程序维护", 400)
			return
		}
		if req.GenMode != "" && req.GenMode != config.GenModeGroup && req.GenMode != config.GenModeUser {
			JErr(w, "gen_mode 只能为 group 或 user", 400)
			return
		}
		id := r.PathValue("id")
		s.LockPurchase()
		var current string
		err := s.DB().QueryRow("SELECT status FROM pool WHERE id=?", id).Scan(&current)
		if err == nil && req.Status != "" {
			if current == "exhausted" && req.Status == "active" {
				err = fmt.Errorf("已耗尽母号不能直接重新启用，请新建母号记录")
			} else {
				err = s.UpdatePoolStatus(id, req.Status)
			}
		}
		if err == nil && req.GenMode != "" {
			err = s.UpdatePoolGenMode(id, req.GenMode)
		}
		s.UnlockPurchase()
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "母号不存在", 404)
			return
		}
		if err != nil {
			JErr(w, err.Error(), 409)
			return
		}
		J(w, map[string]string{"ok": "true"})
	}
}

func hCheckPoolQuota(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		id := r.PathValue("id")
		p, err := s.GetPool(id)
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "池条目不存在", 404)
			return
		}
		if err != nil {
			JErr(w, "读取池条目失败", 500)
			return
		}

		client := awsx.NewWithProxy(p.AccessKey, p.SecretKey, p.Region, s.ProxyConfig())
		quotas, err := client.GetKiroQuota()
		if err != nil {
			JErr(w, "查询配额失败: "+err.Error(), 500)
			return
		}

		qJSON, err := json.Marshal(quotas)
		if err != nil {
			JErr(w, "配额结果序列化失败", 500)
			return
		}
		if err := s.UpdatePoolQuotaInfo(id, string(qJSON)); err != nil {
			JErr(w, "保存配额结果失败", 500)
			return
		}

		hasAccess := false
		for _, q := range quotas {
			if q.HasKiroAccess {
				hasAccess = true
				break
			}
		}

		J(w, map[string]interface{}{
			"quotas":     quotas,
			"has_access": hasAccess,
		})
	}
}

// hPoolOverage 单独给一个母号开 / 关超刷。开号流程里本来就有这一步，但对
// 已经开过号的老母号得能单独补一刀。UpdateProfile 需要的 instanceArn /
// profileArn / profileName 库里都没存，这里全部用 AK/SK 现查——所以任何一个
// 已经开过号的母号都能直接调，不依赖历史数据。
func hPoolOverage(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		id := r.PathValue("id")
		p, err := s.GetPool(id)
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "母号不存在", 404)
			return
		}
		if err != nil {
			JErr(w, "读取母号失败", 500)
			return
		}

		// 不带 body 就是「开」，带 {"enabled":false} 可以关回去。
		var req struct {
			Enabled *bool `json:"enabled"`
		}
		_ = readBody(r, &req)
		enabled := req.Enabled == nil || *req.Enabled

		action := "开启"
		if !enabled {
			action = "关闭"
		}
		poolLabel := p.AccessKey[:min(8, len(p.AccessKey))] + "..."
		logger := func(msg string) { log.Printf("[超刷] %s %s", poolLabel, msg) }

		prov, err := kiro.NewProvisioner(p.AccessKey, p.SecretKey, p.Region, s.ProxyConfig(), logger)
		if err != nil {
			JErr(w, "母号凭证不可用: "+err.Error(), 502)
			return
		}
		profileArn, err := prov.SetOverageForAccount(enabled)
		if err != nil {
			s.AddSysLog(clientIP(r), uid(r), fmt.Sprintf("%s母号 %s 超刷失败: %v", action, poolLabel, err))
			JErr(w, action+"超刷失败: "+err.Error(), 502)
			return
		}

		s.AddSysLog(clientIP(r), uid(r), fmt.Sprintf("%s母号 %s 超刷", action, poolLabel))
		J(w, map[string]interface{}{
			"ok":          true,
			"enabled":     enabled,
			"profile_arn": profileArn,
		})
	}
}

func hUpdatePoolMetadata(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		id := r.PathValue("id")
		var req struct {
			Metadata string `json:"metadata"`
		}
		if readBody(r, &req) != nil {
			JErr(w, "bad request", 400)
			return
		}
		if err := s.UpdatePoolMetadata(id, req.Metadata); errors.Is(err, sql.ErrNoRows) {
			JErr(w, "池条目不存在", 404)
			return
		} else if err != nil {
			JErr(w, "保存模型元数据失败", 500)
			return
		}
		J(w, map[string]string{"ok": "true"})
	}
}

// ── Users ─────────────────────────────────────────────────────────

func hListUsers(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		page := pageParams(r)
		list, total, err := s.ListUsersPage(page)
		if err != nil {
			JErr(w, "查询用户失败", 500)
			return
		}
		J(w, paged(list, total, page))
	}
}

func hCreateUser(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			Name        string `json:"name"`
			MinPurchase int    `json:"min_purchase"`
			MaxPurchase int    `json:"max_purchase"`
			MaxQuota    int    `json:"max_quota"`
			Reserved    int    `json:"reserved"`
			WebhookURL  string `json:"webhook_url"`
		}
		if readBody(r, &req) != nil || req.Name == "" {
			JErr(w, "name required", 400)
			return
		}
		if req.MinPurchase < 1 {
			req.MinPurchase = 1
		}
		if req.MaxPurchase < 1 {
			req.MaxPurchase = 10
		}
		if req.MaxQuota < 0 || req.Reserved < 0 || req.MaxPurchase < req.MinPurchase || req.Reserved > req.MaxPurchase {
			JErr(w, "用户额度参数无效", 400)
			return
		}
		clean, err := webhook.ValidateURL(req.WebhookURL)
		if err != nil {
			JErr(w, err.Error(), 400)
			return
		}
		s.LockPurchase()
		u, err := s.CreateUser(req.Name, req.MinPurchase, req.MaxPurchase, req.MaxQuota, req.Reserved, clean)
		s.UnlockPurchase()
		if err != nil {
			JErr(w, err.Error(), 500)
			return
		}
		J(w, u)
	}
}

func hUpdateUser(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			MinPurchase      int    `json:"min_purchase"`
			MaxPurchase      int    `json:"max_purchase"`
			MaxQuota         int    `json:"max_quota"`
			ExpectedMaxQuota *int   `json:"expected_max_quota"`
			Reserved         int    `json:"reserved"`
			WebhookURL       string `json:"webhook_url"`
		}
		if readBody(r, &req) != nil {
			JErr(w, "请求格式错误", 400)
			return
		}
		if req.MinPurchase < 1 || req.MaxPurchase < req.MinPurchase || req.MaxQuota < 0 || req.Reserved < 0 || req.Reserved > req.MaxPurchase {
			JErr(w, "用户额度参数无效", 400)
			return
		}
		if req.ExpectedMaxQuota == nil || *req.ExpectedMaxQuota < 0 {
			JErr(w, "必须提供 expected_max_quota，避免覆盖并发扣费", 400)
			return
		}
		clean, err := webhook.ValidateURL(req.WebhookURL)
		if err != nil {
			JErr(w, err.Error(), 400)
			return
		}
		s.LockPurchase()
		err = s.UpdateUser(r.PathValue("id"), req.MinPurchase, req.MaxPurchase, req.MaxQuota, req.Reserved, clean, *req.ExpectedMaxQuota)
		s.UnlockPurchase()
		if err != nil {
			if errors.Is(err, store.ErrUserQuotaChanged) {
				JErr(w, "用户余额已发生变化，请刷新后重新编辑", 409)
				return
			}
			if errors.Is(err, sql.ErrNoRows) {
				JErr(w, "用户不存在", 404)
				return
			}
			JErr(w, "保存失败", 500)
			return
		}
		s.AddSysLog(clientIP(r), uid(r), fmt.Sprintf("修改用户 %s：余额 %d → %d，最小 %d，最大 %d，预留 %d",
			r.PathValue("id"), *req.ExpectedMaxQuota, req.MaxQuota, req.MinPurchase, req.MaxPurchase, req.Reserved))
		J(w, map[string]string{"ok": "true"})
	}
}

func hDeleteUser(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		s.LockPurchase()
		err := s.DeleteUser(r.PathValue("id"))
		s.UnlockPurchase()
		if err != nil {
			JErr(w, err.Error(), 409)
			return
		}
		J(w, map[string]string{"ok": "true"})
	}
}

// ── API Keys ──────────────────────────────────────────────────────

func hListKeys(s *store.Store, um *usage.Monitor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		query := r.URL.Query()
		filter := store.KeyFilter{
			Status: query.Get("status"),
			PoolID: query.Get("pool_id"),
			UserID: query.Get("user_id"),
			Search: query.Get("q"),
		}
		page := pageParams(r)
		list, total, err := s.ListKeysPage(filter, page)
		if err != nil {
			JErr(w, "查询 Key 失败", 500)
			return
		}

		// 实时消耗只对当前页的 Key 做一次映射查找，不再遍历全表。
		usageMap := map[string]float64{}
		if um != nil {
			for _, st := range um.Snapshot() {
				usageMap[st.KeyID] = st.AvgPerMin
			}
		}
		for i := range list {
			// 优先用内存里现算的实时值；窗口已清空（如 Key 被判死）时
			// 保留库里持久化的最后一次平均消耗，避免直接显示为 0。
			if avg, hasRealtime := usageMap[list[i].ID]; hasRealtime {
				list[i].AvgPerMin = avg
			}
		}
		J(w, paged(list, total, page))
	}
}

func hPoolReservations(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		list, err := s.PoolReservations(r.PathValue("id"))
		if err != nil {
			JErr(w, "查询预留状态失败", 500)
			return
		}
		J(w, list)
	}
}

func hImportKeys(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			PoolID string `json:"pool_id"`
			Raw    string `json:"raw"`
		}
		if readBody(r, &req) != nil || req.Raw == "" {
			JErr(w, "raw data required", 400)
			return
		}
		var keys []store.APIKey
		lines := strings.Split(req.Raw, "\n")
		if len(lines) > 10000 {
			JErr(w, "一次最多导入 10000 条 Key", 400)
			return
		}
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			p := strings.SplitN(line, "|", 4)
			k := store.APIKey{}
			if len(p) >= 1 {
				k.Account = p[0]
			}
			if len(p) >= 2 {
				k.Password = p[1]
			}
			if len(p) >= 3 {
				k.KeyValue = p[2]
			}
			if len(p) >= 4 {
				k.IssuerURL = p[3]
			}
			if k.KeyValue == "" {
				continue
			}
			keys = append(keys, k)
		}
		n, err := s.ImportKeys("", req.PoolID, keys)
		if err != nil {
			JErr(w, err.Error(), 500)
			return
		}
		J(w, map[string]int{"imported": n})
	}
}

func hTestKey(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		id := r.PathValue("id")
		var kv, curStatus string
		err := s.DB().QueryRow("SELECT key_value,status FROM api_keys WHERE id=?", id).Scan(&kv, &curStatus)
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "key 不存在", 404)
			return
		}
		if err != nil {
			JErr(w, "读取 Key 失败", 500)
			return
		}

		region := s.Get("default_region")
		if region == "" {
			region = "us-east-1"
		}

		st, msg := kiro.CheckAPIKey(kv, region, s.ProxyConfig())
		checkResult := st
		if checkResult == "unknown" {
			if err := s.UpdateKeyCheckMetadata(id, msg); err != nil {
				JErr(w, "保存检测结果失败", 500)
				return
			}
			J(w, map[string]string{"status": curStatus, "check_result": checkResult, "error": msg})
			return
		}
		var duplicateRows int
		if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE key_value=?", kv).Scan(&duplicateRows); err != nil {
			JErr(w, "检查历史重复记录失败", 500)
			return
		}

		// 已经处于非 active 状态的历史重复凭证，即使检测暂时存活也不能
		// 自动恢复为库存；否则旧 dead 行可能绕过启动隔离再次出售。
		if checkResult == "active" && curStatus != "active" && curStatus != "sold" && duplicateRows > 1 {
			msg = strings.TrimSpace("检测结果为存活，但该凭证存在历史重复记录，已保留原状态，需人工核账。 " + msg)
			if err := s.UpdateKeyCheckMetadata(id, msg); err != nil {
				JErr(w, "保存检测结果失败", 500)
				return
			}
			J(w, map[string]string{"status": curStatus, "check_result": checkResult, "error": msg})
			return
		}

		var updateErr error
		switch curStatus {
		case "sold":
			updateErr = s.UpdateKeyStatusKeepSold(id, checkResult, msg)
			if checkResult == "dead" {
				st = "dead"
			} else {
				st = curStatus
			}
		case "duplicate", "revoked":
			// 历史重复证据、已吊销的轮换旧号都只更新检测时间与错误信息，
			// 绝不能因一次检测结果重新进入库存或被改判为死号。
			updateErr = s.UpdateKeyCheckMetadata(id, msg)
			st = curStatus
		default:
			updateErr = s.UpdateKeyStatus(id, checkResult, msg)
		}
		if updateErr != nil {
			JErr(w, "保存检测结果失败", 500)
			return
		}
		// Return the committed database state rather than the requested state.
		// This matters when a concurrent purchase changed active -> sold or when
		// the parent pool became exhausted while the network check was running.
		if err := s.DB().QueryRow("SELECT status FROM api_keys WHERE id=?", id).Scan(&st); err != nil {
			JErr(w, "读取检测后状态失败", 500)
			return
		}
		J(w, map[string]string{"status": st, "check_result": checkResult, "error": msg})
	}
}

func hCheckAll(s *store.Store, ck *checker.Checker) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		if !ck.TryCheck() {
			JErr(w, "已有检测任务在运行", http.StatusConflict)
			return
		}
		J(w, map[string]string{"status": "started"})
	}
}

// hExportKeys 按当前过滤条件导出 Key 明文。导出天然要跨页，所以单独走一条
// 只查 key_value 的接口，而不是让前端为了导出把整表分页拉回来。
func hExportKeys(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		query := r.URL.Query()
		filter := store.KeyFilter{
			Status: query.Get("status"),
			PoolID: query.Get("pool_id"),
			UserID: query.Get("user_id"),
			Search: query.Get("q"),
		}
		values, err := s.ExportKeyValues(filter, 0)
		if err != nil {
			JErr(w, "导出 Key 失败", 500)
			return
		}
		s.AddSysLog(clientIP(r), uid(r), fmt.Sprintf("导出 %d 个 Key（状态 %q，母号 %q）",
			len(values), filter.Status, filter.PoolID))
		J(w, map[string]interface{}{"count": len(values), "keys": values})
	}
}

// hPoolModels 按需返回单个母号的模型 JSON。列表只给数量，避免 66 个母号
// 把 540KB 的模型数据一起推给浏览器。
func hPoolModels(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		metadata, err := s.PoolMetadata(r.PathValue("id"))
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "母号不存在", 404)
			return
		}
		if err != nil {
			JErr(w, "读取模型列表失败", 500)
			return
		}
		J(w, map[string]string{"metadata": metadata})
	}
}

func hDeleteKey(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		s.LockPurchase()
		err := s.DeleteKey(r.PathValue("id"))
		s.UnlockPurchase()
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "Key 不存在", 404)
			return
		}
		if err != nil {
			JErr(w, err.Error(), 409)
			return
		}
		J(w, map[string]string{"ok": "true"})
	}
}

// hRevokeKey 手动吊销一个 Key：先把它移出可售库存，再调用远端 DeleteApiKey。
// 远端失败会把本地状态回滚成原样，因此失败后可以安全重试。
func hRevokeKey(s *store.Store, um *usage.Monitor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		id := r.PathValue("id")
		if um.IsRotating(id) {
			JErr(w, "该 Key 正在超额自动轮换中，请稍后再试", 409)
			return
		}

		prevStatus, sessionCookie, err := s.BeginKeyRevoke(id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			JErr(w, "Key 不存在", 404)
			return
		case errors.Is(err, store.ErrKeyAlreadyRevoked):
			JErr(w, err.Error(), 409)
			return
		case errors.Is(err, store.ErrKeyNoSession):
			JErr(w, err.Error(), 400)
			return
		case err != nil:
			JErr(w, "标记吊销失败", 500)
			return
		}

		lg := func(msg string) { log.Println("[吊销] " + msg) }
		var sess sso.SessionCookieInfo
		if err := json.Unmarshal([]byte(sessionCookie), &sess); err != nil {
			s.AbortKeyRevoke(id, prevStatus, "吊销失败: session 解析错误")
			JErr(w, "session 解析失败，无法吊销", 400)
			return
		}

		proxy := s.ProxyConfig()
		// 有 key_id 就精确吊销这一个；老记录没存 key_id 时只能按 profile
		// 列出并吊销该账号名下的 Key（同一账号本就只签发一个）。
		if sess.KeyID != "" {
			err = sso.RevokeAPIKeyByKeyID(sess.KeyID, sessionCookie, proxy, lg)
		} else {
			err = sso.RevokeAPIKeyBySession(sessionCookie, proxy, lg)
		}
		if err != nil {
			msg := "吊销失败: " + err.Error()
			lg(fmt.Sprintf("Key %s 远端吊销失败，已还原为 %s: %v", id[:min(12, len(id))], prevStatus, err))
			if abortErr := s.AbortKeyRevoke(id, prevStatus, msg); abortErr != nil {
				lg(fmt.Sprintf("Key %s 状态还原失败: %v", id[:min(12, len(id))], abortErr))
			}
			JErr(w, msg, 502)
			return
		}

		note := "手动吊销 (原状态: " + prevStatus + ")"
		if err := s.FinishKeyRevoke(id, note); err != nil {
			// 远端已经吊销成功，本地状态也已是 revoked，只是备注没写上，
			// 不能反过来报失败让管理员以为 Key 还活着。
			lg(fmt.Sprintf("Key %s 已远端吊销，但写入备注失败: %v", id[:min(12, len(id))], err))
		}
		um.ForgetKey(id)
		s.AddSysLog(clientIP(r), uid(r), fmt.Sprintf("手动吊销 Key %s (原状态: %s)", id[:min(12, len(id))], prevStatus))
		J(w, map[string]string{"status": "revoked", "prev_status": prevStatus})
	}
}

func hMarkSold(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			IDs []string `json:"ids"`
		}
		if readBody(r, &req) != nil || len(req.IDs) == 0 {
			JErr(w, "ids required", 400)
			return
		}
		if len(req.IDs) > 1000 {
			JErr(w, "一次最多出库 1000 个 Key", 400)
			return
		}
		s.LockPurchase()
		defer s.UnlockPurchase()
		tx, err := s.DB().Begin()
		if err != nil {
			JErr(w, "系统错误", 500)
			return
		}
		defer tx.Rollback()

		// Deduplicate IDs and count only currently eligible inventory by pool.
		seen := make(map[string]struct{})
		eligible := make([]string, 0, len(req.IDs))
		selectedByPool := make(map[string]int)
		for _, id := range req.IDs {
			if _, ok := seen[id]; ok {
				continue
			}
			seen[id] = struct{}{}
			var poolID string
			err := tx.QueryRow(`SELECT COALESCE(pool_id,'') FROM api_keys
				WHERE id=? AND status='active' AND (user_id='' OR user_id IS NULL)`, id).Scan(&poolID)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				JErr(w, "读取库存失败", 500)
				return
			}
			eligible = append(eligible, id)
			selectedByPool[poolID]++
		}
		if len(eligible) == 0 {
			JErr(w, "没有可出库的 Key", 409)
			return
		}

		for poolID, selected := range selectedByPool {
			if poolID == "" {
				continue
			}
			var stock int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM api_keys
				WHERE pool_id=? AND status='active' AND (user_id='' OR user_id IS NULL)`, poolID).Scan(&stock); err != nil {
				JErr(w, "读取库存失败", 500)
				return
			}
			locked, err := store.ReservedOutstandingAll(tx, poolID)
			if err != nil {
				JErr(w, "计算预留库存失败", 500)
				return
			}
			if stock-selected < locked {
				JErr(w, fmt.Sprintf("选中的 Key 包含用户预留库存；该母号最多还能出库 %d 个", max(stock-locked, 0)), 409)
				return
			}
		}

		for _, id := range eligible {
			res, err := tx.Exec("UPDATE api_keys SET status='sold' WHERE id=? AND status='active' AND (user_id='' OR user_id IS NULL)", id)
			if err != nil {
				JErr(w, "出库失败", 500)
				return
			}
			changed, err := res.RowsAffected()
			if err != nil {
				JErr(w, "确认出库结果失败", 500)
				return
			}
			if changed != 1 {
				JErr(w, "库存已变化，请重试", 409)
				return
			}
		}
		if err := tx.Commit(); err != nil {
			JErr(w, "出库提交失败", 500)
			return
		}
		s.AddSysLog(clientIP(r), uid(r), fmt.Sprintf("手动出库 %d 个 Key", len(eligible)))
		J(w, map[string]int{"sold": len(eligible)})
	}
}

func hQuickExport(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			Count  int    `json:"count"`
			PoolID string `json:"pool_id"`
		}
		if readBody(r, &req) != nil || req.Count < 1 || req.Count > 1000 {
			JErr(w, "count 必须在 1 到 1000 之间", 400)
			return
		}

		s.LockPurchase()
		defer s.UnlockPurchase()

		tx, err := s.DB().Begin()
		if err != nil {
			JErr(w, "系统错误", 500)
			return
		}
		defer tx.Rollback()

		q := `SELECT COALESCE(k.pool_id,''),COUNT(*)
			FROM api_keys k LEFT JOIN pool p ON k.pool_id=p.id
			WHERE k.status='active' AND (k.user_id='' OR k.user_id IS NULL)
			AND (COALESCE(k.pool_id,'')='' OR p.status='active')`
		var args []interface{}
		if req.PoolID != "" {
			q += " AND k.pool_id=?"
			args = append(args, req.PoolID)
		}
		q += " GROUP BY COALESCE(k.pool_id,'') ORDER BY COALESCE(k.pool_id,'')"
		rows, err := tx.Query(q, args...)
		if err != nil {
			JErr(w, "查询失败", 500)
			return
		}
		var pools []struct {
			id    string
			count int
		}
		for rows.Next() {
			var p struct {
				id    string
				count int
			}
			if err := rows.Scan(&p.id, &p.count); err != nil {
				rows.Close()
				JErr(w, "查询失败", 500)
				return
			}
			pools = append(pools, p)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			JErr(w, "查询失败", 500)
			return
		}
		rows.Close()

		var ids, keys []string
		need := req.Count
		for _, p := range pools {
			if need <= 0 {
				break
			}
			available := p.count
			if p.id != "" {
				locked, err := store.ReservedOutstandingAll(tx, p.id)
				if err != nil {
					JErr(w, "计算预留库存失败", 500)
					return
				}
				available -= locked
				if available < 0 {
					available = 0
				}
			}
			take := min(available, need)
			if take <= 0 {
				continue
			}
			keyRows, err := tx.Query(`SELECT id,key_value FROM api_keys
				WHERE status='active' AND (user_id='' OR user_id IS NULL) AND COALESCE(pool_id,'')=?
				ORDER BY created_at,id LIMIT ?`, p.id, take)
			if err != nil {
				JErr(w, "查询失败", 500)
				return
			}
			for keyRows.Next() {
				var id, key string
				if err := keyRows.Scan(&id, &key); err != nil {
					keyRows.Close()
					JErr(w, "查询失败", 500)
					return
				}
				ids = append(ids, id)
				keys = append(keys, key)
				need--
			}
			if err := keyRows.Err(); err != nil {
				keyRows.Close()
				JErr(w, "查询失败", 500)
				return
			}
			keyRows.Close()
		}

		if len(ids) == 0 {
			JErr(w, "无公共可出库 Key（其余库存已被用户预留）", 403)
			return
		}
		for _, id := range ids {
			res, err := tx.Exec("UPDATE api_keys SET status='sold' WHERE id=? AND status='active' AND (user_id='' OR user_id IS NULL)", id)
			if err != nil {
				JErr(w, "出库失败", 500)
				return
			}
			changed, err := res.RowsAffected()
			if err != nil {
				JErr(w, "确认出库结果失败", 500)
				return
			}
			if changed != 1 {
				JErr(w, "库存已变化，请重试", 409)
				return
			}
		}
		if err := tx.Commit(); err != nil {
			JErr(w, "出库提交失败", 500)
			return
		}
		s.AddSysLog(clientIP(r), uid(r), fmt.Sprintf("快速出库 %d 个 Key (请求 %d，已保留用户预留)", len(keys), req.Count))
		J(w, map[string]interface{}{"count": len(keys), "keys": keys})
	}
}

// ── Generate ──────────────────────────────────────────────────────

func hGenerate(s *store.Store, ck *checker.Checker) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			PoolID string `json:"pool_id"`
			Count  int    `json:"count"`
		}
		if readBody(r, &req) != nil {
			JErr(w, "bad request", 400)
			return
		}
		if req.Count < 1 || req.Count > 1000 {
			JErr(w, "count 必须在 1 到 1000 之间", 400)
			return
		}

		var pool *store.PoolEntry
		var err error
		if req.PoolID != "" {
			pool, err = s.GetPool(req.PoolID)
		} else {
			pool, err = s.GetActivePool()
		}
		if errors.Is(err, sql.ErrNoRows) || pool == nil || (err == nil && pool.Status != "active") {
			JErr(w, "无可用 AK/SK", 400)
			return
		}
		if err != nil {
			JErr(w, "读取 AK/SK 失败", 500)
			return
		}

		if pool.QuotaInfo != "" {
			var quotas []struct {
				HasKiroAccess bool `json:"has_kiro_access"`
			}
			if err := json.Unmarshal([]byte(pool.QuotaInfo), &quotas); err != nil {
				JErr(w, "该 AK/SK 的配额缓存格式损坏，请重新查询配额", 409)
				return
			}
			if len(quotas) > 0 && !quotas[0].HasKiroAccess {
				JErr(w, "该 AK/SK 无 Kiro 权限 (Applied≠100)，请更换或申请配额", 403)
				return
			}
		}

		if !ck.TryGenerate(pool, req.Count) {
			JErr(w, "已有开号任务在运行，请等待完成", 409)
			return
		}

		J(w, map[string]interface{}{
			"status":     "started",
			"count":      req.Count,
			"pool_id":    pool.ID,
			"pool_ak":    pool.AccessKey[:min(8, len(pool.AccessKey))] + "...",
			"gen_mode":   pool.GenMode,
			"mode_label": config.GenModeLabel(pool.GenMode),
		})
	}
}

// ── Settings ──────────────────────────────────────────────────────

func hGetSettings(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		settings, err := s.AllSettings()
		if err != nil {
			JErr(w, "读取设置失败", 500)
			return
		}
		J(w, settings)
	}
}

func hPutSettings(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req map[string]string
		if readBody(r, &req) != nil || len(req) == 0 {
			JErr(w, "bad request", 400)
			return
		}
		validated := make(map[string]string, len(req))
		for k, v := range req {
			clean, err := validateSettingValue(k, v)
			if err != nil {
				JErr(w, err.Error(), 400)
				return
			}
			validated[k] = clean
		}
		if err := s.SetSettings(validated); err != nil {
			JErr(w, "保存设置失败", 500)
			return
		}
		J(w, map[string]string{"ok": "true"})
	}
}

// ── Gen Logs ──────────────────────────────────────────────────────

func hGenLogs(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		page := pageParams(r)
		list, total, err := s.ListGenLogsPage(page)
		if err != nil {
			JErr(w, "查询开号日志失败", 500)
			return
		}
		J(w, paged(list, total, page))
	}
}

// hGenLogOutput 按需返回单条开号日志的完整输出。列表只带预览，完整输出
// 单条能到 118KB，不能跟着列表一起下发。
func hGenLogOutput(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		output, err := s.GenLogOutput(r.PathValue("id"))
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "日志不存在", 404)
			return
		}
		if err != nil {
			JErr(w, "读取开号日志失败", 500)
			return
		}
		J(w, map[string]string{"output": output})
	}
}

// ── My Keys (user-facing, simple format) ──────────────────────────

func hMyKeys(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := uid(r)
		keys, err := s.ListKeys(id)
		if err != nil {
			JErr(w, "查询 Key 失败", 500)
			return
		}
		showHistory := r.URL.Query().Get("history") == "1"
		type brief struct {
			Key       string `json:"key"`
			Account   string `json:"account,omitempty"`
			Password  string `json:"password,omitempty"`
			IssuerURL string `json:"issuer_url,omitempty"`
			Status    string `json:"status"`
			CreatedAt string `json:"created_at"`
		}
		var out []brief
		for _, k := range keys {
			// sold is an ownership state, not a health state. A user's purchased
			// key remains usable until its pool is detected dead.
			status := k.Status
			if status == "sold" {
				status = "active"
			}
			if status == "active" || showHistory {
				out = append(out, brief{
					Key:       k.KeyValue,
					Account:   k.Account,
					Password:  k.Password,
					IssuerURL: k.IssuerURL,
					Status:    status,
					CreatedAt: k.CreatedAt,
				})
			}
		}
		if out == nil {
			out = []brief{}
		}
		active := 0
		for _, k := range out {
			if k.Status == "active" {
				active++
			}
		}
		J(w, map[string]interface{}{
			"count":  len(out),
			"active": active,
			"keys":   out,
		})
	}
}

// hMyKeysCreatedAt returns the earliest database creation time among all Key
// records owned by the authenticated user. The endpoint accepts no Key input
// and never returns a Key value.
func hMyKeysCreatedAt(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		createdAt, keyCount, err := s.FirstKeyCreatedAt(uid(r))
		if err != nil {
			JErr(w, "查询最早 Key 入库时间失败", 500)
			return
		}
		J(w, map[string]interface{}{
			"created_at": createdAt,
			"key_count":  keyCount,
		})
	}
}

// ── Purchase (用户主动拉取 key，扣余额) ──────────────────────────

func hPurchase(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := uid(r)
		var req struct {
			Count         int    `json:"count"`
			ClientOrderID string `json:"client_order_id"`
		}
		if readBody(r, &req) != nil {
			JErr(w, "请求格式错误", 400)
			return
		}
		if req.Count < 1 || req.Count > 1000 {
			JErr(w, "count 必须在 1 到 1000 之间", 400)
			return
		}
		headerOrderID := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if req.ClientOrderID != "" && headerOrderID != "" && !strings.EqualFold(req.ClientOrderID, headerOrderID) {
			JErr(w, "client_order_id 与 Idempotency-Key 不一致", 400)
			return
		}
		if req.ClientOrderID == "" {
			req.ClientOrderID = headerOrderID
		}
		if !validClientOrderID(req.ClientOrderID) {
			JErr(w, "必须提供32位十六进制 client_order_id（也可使用 Idempotency-Key 请求头）", 400)
			return
		}
		req.ClientOrderID = strings.ToLower(req.ClientOrderID)

		// Serialize purchases in this process. Together with the database unique
		// constraint this prevents a retry from assigning another batch of keys.
		s.LockPurchase()
		defer s.UnlockPurchase()

		var previousCount int
		var previousResponse string
		err := s.DB().QueryRow(`SELECT requested_count,response_json FROM purchase_orders
			WHERE user_id=? AND client_order_id=?`, id, req.ClientOrderID).
			Scan(&previousCount, &previousResponse)
		if err == nil {
			if previousCount != req.Count {
				JErr(w, "该订单号已用于不同的提取数量", 409)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(previousResponse))
			return
		}
		if err != sql.ErrNoRows {
			JErr(w, "系统错误", 500)
			return
		}

		var u store.User
		var adm int
		var reserved int
		err = s.DB().QueryRow("SELECT id,min_purchase,max_purchase,max_quota,is_admin,COALESCE(reserved,0) FROM users WHERE id=?", id).
			Scan(&u.ID, &u.MinPurchase, &u.MaxPurchase, &u.MaxQuota, &adm, &reserved)
		if err != nil {
			JErr(w, "用户不存在", 404)
			return
		}

		isAdmin := adm == 1
		if u.MaxQuota <= 0 && !isAdmin {
			JErr(w, "余额不足", 403)
			return
		}

		count := req.Count
		if !isAdmin {
			if count < u.MinPurchase {
				JErr(w, fmt.Sprintf("最少提取 %d 个", u.MinPurchase), 400)
				return
			}
			if count > u.MaxQuota {
				count = u.MaxQuota
			}
		}

		type keyBrief struct {
			Key       string `json:"key"`
			Account   string `json:"account,omitempty"`
			Password  string `json:"password,omitempty"`
			IssuerURL string `json:"issuer_url,omitempty"`
		}

		tx, err := s.DB().Begin()
		if err != nil {
			JErr(w, "系统错误", 500)
			return
		}
		defer tx.Rollback()

		// 按母号逐个拉，每个母号限制可拉数量
		poolRows, err := tx.Query(
			`SELECT k.pool_id, COUNT(*) FROM api_keys k
			 INNER JOIN pool p ON k.pool_id = p.id
			 WHERE (k.user_id='' OR k.user_id IS NULL) AND k.status='active' AND p.status='active'
			 GROUP BY k.pool_id ORDER BY k.pool_id`)
		if err != nil {
			JErr(w, "查询库存失败", 500)
			return
		}
		type poolInfo struct {
			id  string
			cnt int
		}
		var poolList []poolInfo
		for poolRows.Next() {
			var pid string
			var cnt int
			if err := poolRows.Scan(&pid, &cnt); err != nil {
				poolRows.Close()
				JErr(w, "读取库存失败", 500)
				return
			}
			poolList = append(poolList, poolInfo{pid, cnt})
		}
		if err := poolRows.Err(); err != nil {
			poolRows.Close()
			JErr(w, "读取库存失败", 500)
			return
		}
		poolRows.Close()

		// 当前用户已从各母号拉走的数量（限制每母号 max_purchase 上限）
		myPulled := make(map[string]int)
		if !isAdmin {
			mpRows, err := tx.Query(
				`SELECT pool_id, COUNT(*) FROM api_keys WHERE user_id=? GROUP BY pool_id`, id)
			if err != nil {
				JErr(w, "查询用户已提取数量失败", 500)
				return
			}
			for mpRows.Next() {
				var pid string
				var cnt int
				if err := mpRows.Scan(&pid, &cnt); err != nil {
					mpRows.Close()
					JErr(w, "读取用户已提取数量失败", 500)
					return
				}
				myPulled[pid] = cnt
			}
			if err := mpRows.Err(); err != nil {
				mpRows.Close()
				JErr(w, "读取用户已提取数量失败", 500)
				return
			}
			mpRows.Close()
		}

		var assigned []keyBrief
		var ids []string
		need := count

		for _, p := range poolList {
			if need <= 0 {
				break
			}
			// 所有出库路径都必须保留用户尚未领取的预留。普通用户可使用
			// 自己的预留和公共余量；管理员只能使用公共余量。
			limit := p.cnt
			if isAdmin {
				locked, err := store.ReservedOutstandingAll(tx, p.id)
				if err != nil {
					JErr(w, "计算预留库存失败", 500)
					return
				}
				limit -= locked
			} else {
				outstandingOthers, err := store.ReservedOutstandingForOthers(tx, p.id, id)
				if err != nil {
					JErr(w, "计算预留库存失败", 500)
					return
				}
				limit -= outstandingOthers
				// 先到先得：多个有余额的预留用户抢同一个池时，彼此的预留会把
				// limit 相互压到 0，谁都拉不动（死锁）。用"自己尚未兑现的预留"
				// 兜底，保证预留用户至少能竞争到自己那一份——谁先提取谁拿到，
				// 另一人这轮拿不到（其未兑现份额在母号结算时照常退款/计费）。
				ownOutstanding := reserved
				if u.MaxPurchase < ownOutstanding {
					ownOutstanding = u.MaxPurchase
				}
				ownOutstanding -= myPulled[p.id]
				if ownOutstanding > limit {
					limit = ownOutstanding
				}
				if limit > p.cnt { // 永远不超过该池物理公共库存
					limit = p.cnt
				}
				remain := u.MaxPurchase - myPulled[p.id]
				if remain < 0 {
					remain = 0
				}
				if limit > remain {
					limit = remain
				}
			}
			if limit < 0 {
				limit = 0
			}
			take := limit
			if take > need {
				take = need
			}
			if take <= 0 {
				continue
			}

			rows, err := tx.Query(
				`SELECT id,key_value,account,password,issuer_url FROM api_keys
				 WHERE (user_id='' OR user_id IS NULL) AND status='active' AND pool_id=?
				 ORDER BY created_at LIMIT ?`, p.id, take)
			if err != nil {
				JErr(w, "读取库存失败", 500)
				return
			}
			for rows.Next() {
				var kid, kv, acc, pw, iu string
				if err := rows.Scan(&kid, &kv, &acc, &pw, &iu); err != nil {
					rows.Close()
					JErr(w, "读取库存失败", 500)
					return
				}
				ids = append(ids, kid)
				assigned = append(assigned, keyBrief{Key: kv, Account: acc, Password: pw, IssuerURL: iu})
				need--
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				JErr(w, "读取库存失败", 500)
				return
			}
			rows.Close()
		}

		if len(ids) == 0 {
			tx.Rollback()
			if reserved == 0 {
				JErr(w, "公共池已被预留用完，请等待补充", 403)
			} else {
				JErr(w, "暂无可用 Key", 404)
			}
			return
		}

		for _, kid := range ids {
			res, err := tx.Exec(`UPDATE api_keys SET user_id=?,status='sold',purchase_order_id=?
				WHERE id=? AND (user_id='' OR user_id IS NULL) AND status='active'`, id, req.ClientOrderID, kid)
			if err != nil {
				JErr(w, "提取失败，请使用同一订单号重试", 500)
				return
			}
			changed, err := res.RowsAffected()
			if err != nil {
				JErr(w, "确认提取结果失败，请使用同一订单号重试", 500)
				return
			}
			if changed != 1 {
				JErr(w, "库存已变化，请使用同一订单号重试", 409)
				return
			}
		}
		newQuota := u.MaxQuota
		if !isAdmin {
			err := tx.QueryRow(`UPDATE users
			SET max_quota=max_quota-?, used_quota=used_quota+?
			WHERE id=? AND max_quota>=?
			RETURNING max_quota`, len(ids), len(ids), id, len(ids)).Scan(&newQuota)
			if errors.Is(err, sql.ErrNoRows) {
				JErr(w, "余额已变化，请使用同一订单号重试", 409)
				return
			}
			if err != nil {
				JErr(w, "扣除余额失败，请使用同一订单号重试", 500)
				return
			}
		}
		response := map[string]interface{}{
			"client_order_id": req.ClientOrderID,
			"purchased":       len(assigned),
			"remaining":       newQuota,
			"keys":            assigned,
		}
		responseJSON, err := json.Marshal(response)
		if err != nil {
			JErr(w, "系统错误", 500)
			return
		}
		if _, err := tx.Exec(`INSERT INTO purchase_orders
			(id,user_id,client_order_id,ip,requested_count,purchased_count,remaining,response_json)
			VALUES (?,?,?,?,?,?,?,?)`, idgen.ID(), id, req.ClientOrderID, clientIP(r), req.Count,
			len(assigned), newQuota, string(responseJSON)); err != nil {
			JErr(w, "保存订单失败，请使用同一订单号重试", 500)
			return
		}
		if err := tx.Commit(); err != nil {
			JErr(w, "提交订单失败，请使用同一订单号重试", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(responseJSON)
	}
}

// ── My Profile (用户自助修改 webhook) ────────────────────────────

func hMyProfile(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := s.AuthByKey(r.Header.Get("X-API-Key"))
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "unauthorized", 401)
			return
		}
		if err != nil {
			JErr(w, "读取用户资料失败", 500)
			return
		}
		J(w, map[string]interface{}{
			"name":         u.Name,
			"quota":        u.MaxQuota,
			"remaining":    u.MaxQuota,
			"used_quota":   u.UsedQuota,
			"min_purchase": u.MinPurchase,
			"max_purchase": u.MaxPurchase,
			"webhook_url":  u.WebhookURL,
		})
	}
}

func hUpdateMyWebhook(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := uid(r)
		var req struct {
			WebhookURL string `json:"webhook_url"`
		}
		if readBody(r, &req) != nil {
			JErr(w, "bad request", 400)
			return
		}
		clean, err := webhook.ValidateURL(req.WebhookURL)
		if err != nil {
			JErr(w, err.Error(), 400)
			return
		}
		if _, err := s.DB().Exec("UPDATE users SET webhook_url=? WHERE id=?", clean, id); err != nil {
			JErr(w, "保存失败", 500)
			return
		}
		J(w, map[string]string{"ok": "true"})
	}
}

func hTestWebhook(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		userID := r.PathValue("id")
		if !s.AllowWebhookTest("admin:" + userID) {
			JErr(w, "测试过于频繁，请稍后再试", 429)
			return
		}
		var name, webhookURL string
		err := s.DB().QueryRow("SELECT name, webhook_url FROM users WHERE id=?", userID).Scan(&name, &webhookURL)
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "用户不存在", 404)
			return
		}
		if err != nil {
			JErr(w, "读取用户 Webhook 失败", 500)
			return
		}
		if webhookURL == "" {
			JErr(w, "该用户未配置 Webhook", 400)
			return
		}
		task := webhook.Task{
			UserID:     userID,
			UserName:   name,
			WebhookURL: webhookURL,
			Payload: webhook.Payload{
				Event:   "test",
				EventID: idgen.ID(),
				Message: "这是一条 Webhook 测试消息",
			},
		}
		if err := webhook.DeliverOnce(s, task); err != nil {
			JErr(w, "推送失败: "+err.Error(), 502)
			return
		}
		s.AddSysLog("system", uid(r), fmt.Sprintf("测试 Webhook: %s → %s", name, webhook.LogTarget(webhookURL)))
		J(w, map[string]string{"ok": "true"})
	}
}

func hTestMyWebhook(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, _ := s.AuthByKey(r.Header.Get("X-API-Key"))
		if u == nil {
			JErr(w, "unauthorized", 401)
			return
		}
		if !s.AllowWebhookTest(u.ID) {
			JErr(w, "测试过于频繁，请稍后再试", 429)
			return
		}
		if u.WebhookURL == "" {
			JErr(w, "未配置 Webhook", 400)
			return
		}
		task := webhook.Task{
			UserID:     u.ID,
			UserName:   u.Name,
			WebhookURL: u.WebhookURL,
			Payload: webhook.Payload{
				Event:   "test",
				EventID: idgen.ID(),
				Message: "这是一条 Webhook 测试消息",
			},
		}
		if err := webhook.DeliverOnce(s, task); err != nil {
			JErr(w, "推送失败: "+err.Error(), 502)
			return
		}
		J(w, map[string]string{"ok": "true"})
	}
}

func hMyStock(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.LockPurchase()
		defer s.UnlockPurchase()

		id := uid(r)
		var quota, minPurchase, maxPurchase, reserved, adm int
		err := s.DB().QueryRow("SELECT max_quota, min_purchase, max_purchase, COALESCE(reserved,0), is_admin FROM users WHERE id=?", id).
			Scan(&quota, &minPurchase, &maxPurchase, &reserved, &adm)
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "用户不存在", 404)
			return
		}
		if err != nil {
			JErr(w, "读取用户额度失败", 500)
			return
		}
		isAdmin := adm == 1

		myPulled := make(map[string]int)
		if !isAdmin {
			mpRows, err := s.DB().Query(
				`SELECT pool_id, COUNT(*) FROM api_keys WHERE user_id=? GROUP BY pool_id`, id)
			if err != nil {
				JErr(w, "查询用户已提取数量失败", 500)
				return
			}
			for mpRows.Next() {
				var pid string
				var cnt int
				if err := mpRows.Scan(&pid, &cnt); err != nil {
					mpRows.Close()
					JErr(w, "读取用户已提取数量失败", 500)
					return
				}
				myPulled[pid] = cnt
			}
			if err := mpRows.Err(); err != nil {
				mpRows.Close()
				JErr(w, "读取用户已提取数量失败", 500)
				return
			}
			mpRows.Close()
		}

		rows, err := s.DB().Query(
			`SELECT k.pool_id, COUNT(*)
			 FROM api_keys k INNER JOIN pool p ON k.pool_id = p.id
			 WHERE (k.user_id='' OR k.user_id IS NULL) AND k.status='active' AND p.status='active'
			 GROUP BY k.pool_id`)
		if err != nil {
			JErr(w, "查询库存失败", 500)
			return
		}
		type stockPool struct {
			id    string
			count int
		}
		var stockPools []stockPool
		for rows.Next() {
			var p stockPool
			if err := rows.Scan(&p.id, &p.count); err != nil {
				rows.Close()
				JErr(w, "读取库存失败", 500)
				return
			}
			stockPools = append(stockPools, p)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			JErr(w, "读取库存失败", 500)
			return
		}
		rows.Close()

		totalAvail := 0
		for _, p := range stockPools {
			pid, cnt := p.id, p.count
			avail := cnt
			if isAdmin {
				locked, err := store.ReservedOutstandingAll(s.DB(), pid)
				if err != nil {
					JErr(w, "计算预留库存失败", 500)
					return
				}
				avail -= locked
			} else {
				outstandingOthers, err := store.ReservedOutstandingForOthers(s.DB(), pid, id)
				if err != nil {
					JErr(w, "计算预留库存失败", 500)
					return
				}
				avail -= outstandingOthers
				// 与 hPurchase 一致的先到先得兜底：自己尚未兑现的预留至少能竞争到，
				// 不被其他预留用户挡成 0；上限不超过该池物理公共库存。
				ownOutstanding := reserved
				if maxPurchase < ownOutstanding {
					ownOutstanding = maxPurchase
				}
				ownOutstanding -= myPulled[pid]
				if ownOutstanding > avail {
					avail = ownOutstanding
				}
				if avail > cnt {
					avail = cnt
				}
				remain := maxPurchase - myPulled[pid]
				if remain < 0 {
					remain = 0
				}
				if avail > remain {
					avail = remain
				}
			}
			if avail < 0 {
				avail = 0
			}
			totalAvail += avail
		}
		if !isAdmin && totalAvail > quota {
			totalAvail = quota
		}
		J(w, map[string]interface{}{
			"max":          totalAvail,  // 本轮实际可提取（已综合余额/库存/预留/每母号上限）
			"min":          minPurchase, // 单次最少提取
			"max_purchase": maxPurchase, // 每个母号的提取上限
			"reserved":     reserved,    // 为该用户预留的数量
			"quota":        quota,       // 剩余余额
		})
	}
}

func hPoolMetrics(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		id := r.PathValue("id")
		p, err := s.GetPool(id)
		if errors.Is(err, sql.ErrNoRows) {
			JErr(w, "池条目不存在", 404)
			return
		}
		if err != nil {
			JErr(w, "读取池条目失败", 500)
			return
		}

		base := awsx.NewWithProxy(p.AccessKey, p.SecretKey, p.Region, s.ProxyConfig())
		sess, err := base.GetSessionToken()
		if err != nil {
			JErr(w, "获取临时凭证失败: "+err.Error(), 500)
			return
		}

		now := time.Now().UTC()
		startOfDay := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
		start := startOfDay.AddDate(0, 0, -7).Unix()
		end := float64(startOfDay.AddDate(0, 0, 1).Unix()) - 0.001

		result, code, err := sess.KiroMgmtQ("KiroControlPlaneQDeveloperService.ListDashboardMetrics", map[string]interface{}{
			"dashboardType": "KIRO",
			"startTime":     start,
			"endTime":       end,
			"granularity":   "DAILY",
		})
		if err != nil {
			JErr(w, "查询失败: "+err.Error(), 500)
			return
		}
		if code != 200 {
			msg := ""
			if result != nil {
				msg = awsx.Str(result, "message") + awsx.Str(result, "Message")
			}
			JErr(w, fmt.Sprintf("查询失败 [%d]: %s", code, msg), code)
			return
		}
		J(w, result)
	}
}

// hKeysUsage 返回所有存活 Key 的近 5 分钟点数消耗统计（峰值/平均），管理员可见。
func hKeysUsage(m *usage.Monitor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		J(w, m.Snapshot())
	}
}

// hMyKeysUsage 返回当前用户名下 Key 的点数消耗统计。
func hMyKeysUsage(m *usage.Monitor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		me := uid(r)
		all := m.Snapshot()
		out := make([]usage.KeyStats, 0)
		for _, st := range all {
			if st.UserID == me {
				out = append(out, st)
			}
		}
		J(w, out)
	}
}

func hSysLogs(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		page := pageParams(r)
		list, total, err := s.ListSysLogsPage(page)
		if err != nil {
			JErr(w, "查询系统日志失败", 500)
			return
		}
		J(w, paged(list, total, page))
	}
}

// hWebhookLogs 返回 webhook 投递记录，支持按母号（pool_id）与事件类型过滤。
func hWebhookLogs(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		page := pageParams(r)
		list, total, err := s.ListWebhookLogsPage(r.URL.Query().Get("pool_id"), r.URL.Query().Get("event"), page)
		if err != nil {
			JErr(w, "查询 Webhook 投递记录失败", 500)
			return
		}
		J(w, paged(list, total, page))
	}
}

func hPurchaseOrders(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		page := pageParams(r)
		orders, total, err := s.ListPurchaseOrdersPage(page)
		if err != nil {
			JErr(w, "查询订单失败", 500)
			return
		}
		J(w, paged(orders, total, page))
	}
}

func hMyPurchaseOrders(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		orders, err := s.ListPurchaseOrdersByUser(uid(r))
		if err != nil {
			JErr(w, "查询订单失败", 500)
			return
		}
		J(w, orders)
	}
}

// ── Status (uptime / system info) ─────────────────────────────────

func hStatus(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		active, dead, total, err := s.CountKeysByStatus()
		if err != nil {
			JErr(w, "读取系统状态失败", 500)
			return
		}
		var stock int
		if err := s.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE (user_id='' OR user_id IS NULL) AND status='active'").Scan(&stock); err != nil {
			JErr(w, "读取库存状态失败", 500)
			return
		}
		upSec := int(time.Since(serverStart).Seconds())
		autoCheck := s.Get("auto_check") == "true" || s.Get("auto_check") == "1"
		autoGen := s.Get("auto_generate") == "true" || s.Get("auto_generate") == "1"
		interval := s.Get("check_interval")
		if interval == "" {
			interval = "30"
		}
		var generating int
		if err := s.DB().QueryRow("SELECT COUNT(*) FROM gen_logs WHERE status='running'").Scan(&generating); err != nil {
			JErr(w, "读取开号状态失败", 500)
			return
		}

		J(w, map[string]interface{}{
			"uptime_seconds": upSec,
			"started_at":     serverStart.Format("2006-01-02 15:04:05"),
			"keys_active":    active,
			"keys_dead":      dead,
			"keys_total":     total,
			"keys_stock":     stock,
			"auto_check":     autoCheck,
			"auto_generate":  autoGen,
			"check_interval": interval,
			"generating":     generating > 0,
		})
	}
}

func hLiveLog(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-API-Key")
		u, err := s.AuthByKey(key)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !u.IsAdmin) {
			http.Error(w, "unauthorized", 401)
			return
		}
		if err != nil {
			http.Error(w, "authentication service unavailable", 500)
			return
		}

		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming not supported", 500)
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("X-Accel-Buffering", "no")

		ch, unsub := livelog.Subscribe()
		defer unsub()

		ctx := r.Context()
		tick := time.NewTicker(15 * time.Second)
		defer tick.Stop()

		for {
			select {
			case msg, ok := <-ch:
				if !ok {
					return
				}
				// Encode every physical log line as an SSE data field. Raw external
				// error text must not be able to inject event/id/retry fields.
				for _, line := range strings.Split(strings.ReplaceAll(msg, "\r", ""), "\n") {
					fmt.Fprintf(w, "data: %s\n", line)
				}
				fmt.Fprint(w, "\n")
				flusher.Flush()
			case <-tick.C:
				fmt.Fprintf(w, ": keepalive\n\n")
				flusher.Flush()
			case <-ctx.Done():
				return
			}
		}
	}
}
