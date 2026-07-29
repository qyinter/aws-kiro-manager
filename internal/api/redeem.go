package api

import (
	"errors"
	"fmt"
	"kiro-manager/internal/store"
	"net/http"
	"strings"
)

// ── Handlers ──────────────────────────────────────────────────────

func hListRedeemCodes(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		status := r.URL.Query().Get("status")
		if status != "" && status != "used" && status != "unused" {
			JErr(w, "status 只能为 used 或 unused", 400)
			return
		}
		page := pageParams(r)
		list, total, err := s.ListRedeemCodesPage(status, r.URL.Query().Get("batch_id"), page)
		if err != nil {
			JErr(w, "查询兑换码失败", 500)
			return
		}
		stats, err := s.RedeemStats()
		if err != nil {
			JErr(w, "统计兑换码失败", 500)
			return
		}
		resp := paged(list, total, page)
		// codes 保留旧字段名，前端和既有脚本都按这个键读当前页数据。
		resp["codes"] = list
		resp["stats"] = stats
		J(w, resp)
	}
}

func hCreateRedeemCodes(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		var req struct {
			Count int    `json:"count"`
			Quota int    `json:"quota"`
			Note  string `json:"note"`
		}
		if readBody(r, &req) != nil {
			JErr(w, "请求格式错误", 400)
			return
		}
		if req.Count < 1 || req.Count > store.MaxRedeemBatch {
			JErr(w, fmt.Sprintf("张数必须在 1 到 %d 之间", store.MaxRedeemBatch), 400)
			return
		}
		if req.Quota < 1 || req.Quota > store.MaxRedeemQuota {
			JErr(w, fmt.Sprintf("每张额度必须在 1 到 %d 之间", store.MaxRedeemQuota), 400)
			return
		}
		note := strings.TrimSpace(req.Note)
		if len(note) > store.MaxRedeemNoteLen {
			JErr(w, "备注过长", 400)
			return
		}
		for _, c := range note {
			if c < 0x20 || c == 0x7f {
				JErr(w, "备注包含控制字符", 400)
				return
			}
		}

		creatorID := uid(r)
		creatorName := s.UserNameByID(creatorID)
		codes, batchID, err := s.CreateRedeemCodes(req.Count, req.Quota, note, creatorID, creatorName)
		if err != nil {
			JErr(w, "创建兑换码失败: "+err.Error(), 500)
			return
		}

		s.AddSysLog(clientIP(r), creatorID, fmt.Sprintf("创建兑换码 %d 张，每张 %d 额度，共 %d 额度（批次 %s，创建人 %s）",
			len(codes), req.Quota, len(codes)*req.Quota, batchID, redeemActorLabel(creatorName, creatorID)))
		J(w, map[string]interface{}{
			"batch_id":     batchID,
			"count":        len(codes),
			"quota":        req.Quota,
			"total_quota":  len(codes) * req.Quota,
			"created_by":   creatorID,
			"created_name": creatorName,
			"codes":        codes,
		})
	}
}

func hDeleteRedeemCode(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		c, err := s.DeleteRedeemCode(r.PathValue("id"))
		if errors.Is(err, store.ErrRedeemCodeNotFound) {
			JErr(w, "兑换码不存在", 404)
			return
		}
		if errors.Is(err, store.ErrRedeemCodeUsed) {
			JErr(w, "该兑换码已被使用，不能删除", 409)
			return
		}
		if err != nil {
			JErr(w, "删除兑换码失败", 500)
			return
		}
		s.AddSysLog(clientIP(r), uid(r), fmt.Sprintf("删除未使用兑换码 %s（%d 额度，批次 %s，创建人 %s）",
			c.Code, c.Quota, c.BatchID, redeemActorLabel(c.CreatedByName, c.CreatedBy)))
		J(w, map[string]string{"ok": "true"})
	}
}

// hBatchDeleteRedeemCodes 处理列表页勾选后的批量删除。选中项里混着已兑换的码
// 不算错误——那些码要留作账目凭证，接口只把它们跳过并在响应里说明。
func hBatchDeleteRedeemCodes(s *store.Store) http.HandlerFunc {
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
		if len(req.IDs) > store.RedeemListLimit {
			JErr(w, fmt.Sprintf("一次最多删除 %d 张兑换码", store.RedeemListLimit), 400)
			return
		}

		result, err := s.DeleteRedeemCodes(req.IDs)
		if err != nil {
			JErr(w, "删除兑换码失败", 500)
			return
		}
		if len(result.Deleted) == 0 {
			JErr(w, "选中的兑换码都不能删除（已被使用或已不存在）", 409)
			return
		}

		codes := make([]string, 0, len(result.Deleted))
		for _, c := range result.Deleted {
			codes = append(codes, c.Code)
		}
		action := fmt.Sprintf("批量删除未使用兑换码 %d 张，共 %d 额度：%s",
			len(result.Deleted), result.Quota, strings.Join(codes, "、"))
		if result.SkippedUsed > 0 || result.SkippedGone > 0 {
			action += fmt.Sprintf("（跳过已使用 %d 张，已不存在 %d 张）", result.SkippedUsed, result.SkippedGone)
		}
		s.AddSysLog(clientIP(r), uid(r), action)
		J(w, result)
	}
}

func hRedeem(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if admin(r) {
			JErr(w, "管理员账号余额不受限，无需使用兑换码", 400)
			return
		}
		var req struct {
			Code string `json:"code"`
		}
		if readBody(r, &req) != nil {
			JErr(w, "请求格式错误", 400)
			return
		}
		code := store.NormalizeRedeemCode(req.Code)
		if code == "" {
			JErr(w, "兑换码格式不正确", 400)
			return
		}

		userID := uid(r)
		userName := s.UserNameByID(userID)
		// 与提取、改余额共用同一把锁，避免兑换与扣费并发写 max_quota。
		s.LockPurchase()
		result, err := s.RedeemForUser(code, userID, userName)
		s.UnlockPurchase()
		if errors.Is(err, store.ErrRedeemCodeNotFound) {
			JErr(w, "兑换码不存在", 404)
			return
		}
		if errors.Is(err, store.ErrRedeemCodeUsed) {
			JErr(w, "该兑换码已被使用", 409)
			return
		}
		if err != nil {
			JErr(w, "兑换失败，请稍后重试", 500)
			return
		}

		// 重放是同一个人对同一张码的重复提交，首次兑换时日志已经写过了。
		// 这里不再补记，否则一次重试风暴就能把操作日志刷满。
		if !result.Replayed {
			s.AddSysLog(clientIP(r), userID, fmt.Sprintf("用户 %s 兑换 %s，充值 %d 额度：余额 %d → %d（该码由 %s 创建）",
				redeemActorLabel(userName, userID), result.Code, result.Quota,
				result.PreviousQuota, result.Balance, redeemActorLabel(result.CreatedByName, "")))
		}
		J(w, result)
	}
}

// redeemActorLabel 优先显示用户名；老数据或已删号时退回 ID，再不济给个占位，
// 保证日志里「是谁」这一栏永远不为空。
func redeemActorLabel(name, id string) string {
	if strings.TrimSpace(name) != "" {
		return name
	}
	if strings.TrimSpace(id) != "" {
		return id
	}
	return "未知"
}
