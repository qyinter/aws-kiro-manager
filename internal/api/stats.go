package api

import (
	"math"
	"net/http"
	"strings"
	"time"

	"kiro-manager/internal/store"
	"kiro-manager/internal/usage"
)

// 汇总类接口。分页之后前端手里只有一页数据，任何「全体合计」都必须服务端算。

// hUserTotals 返回全体用户的余额账目汇总，供用户管理页顶部的统计卡使用。
func hUserTotals(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !needAdmin(w, r) {
			return
		}
		totals, err := s.UserTotals()
		if err != nil {
			JErr(w, "统计用户失败", 500)
			return
		}
		J(w, totals)
	}
}

// hUsageSummary 汇总「当前用户」本轮活跃 Key 的消耗强度。
//
// 只看自己名下的 Key：用户关心的是自己烧得多快，全站合计对他既没用，也不该看到。
// 同时返回合计和单 Key 平均，两个数各有用途，不能互相替代：
// per_min 是名下各 Key 的合计消耗量（手里 5 个 Key 各烧 10，实际就是每分钟 50）；
// avg_per_key 是单 Key 消耗强度，和封禁阈值同量纲，能直接对照。前端卡面显示后者。
// 只统计采样过、且窗口内确实有消耗数据的 Key，避免刚出库还没跑起来的 Key
// 用一堆 0 把数字压下去。
func hUsageSummary(m *usage.Monitor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		me := uid(r)
		activeKeys := 0
		var total float64
		if m != nil {
			for _, st := range m.Snapshot() {
				if st.UserID != me || st.Samples <= 0 || st.AvgPerMin <= 0 {
					continue
				}
				activeKeys++
				total += st.AvgPerMin
			}
		}

		avgPerKey := 0.0
		if activeKeys > 0 {
			avgPerKey = round2(total / float64(activeKeys))
		}

		J(w, map[string]interface{}{
			"per_min":     round2(total), // 我名下活跃 Key 每分钟消耗合计
			"avg_per_key": avgPerKey,     // 我的单 Key 平均每分钟消耗
			"active_keys": activeKeys,
		})
	}
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

// hMyGenLogs 给用户看的开号节奏：最近几次开号的时间、数量、状态，外加平均间隔。
// 用户关心的是「多久补一次货」，所以间隔比日志正文有用得多；正文含账号密码，
// 本来也不该给用户看。
func hMyGenLogs(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		logs, err := s.RecentGenLogs(5)
		if err != nil {
			JErr(w, "查询开号记录失败", 500)
			return
		}
		J(w, map[string]interface{}{
			"items":            logs,
			"avg_interval_min": averageIntervalMinutes(logs),
		})
	}
}

// averageIntervalMinutes 按相邻两次开号的时间差求平均，单位分钟。
// 不足两条、或时间戳解析不出来时返回 0，前端据此显示「-」。
func averageIntervalMinutes(logs []store.RecentGenLog) float64 {
	times := make([]time.Time, 0, len(logs))
	for _, l := range logs {
		t, err := time.ParseInLocation("2006-01-02 15:04:05", strings.TrimSpace(l.CreatedAt), time.Local)
		if err != nil {
			continue
		}
		times = append(times, t)
	}
	if len(times) < 2 {
		return 0
	}
	// RecentGenLogs 已按时间倒序，相邻差值取绝对值即可。
	var total float64
	for i := 1; i < len(times); i++ {
		total += math.Abs(times[i-1].Sub(times[i]).Minutes())
	}
	return round2(total / float64(len(times)-1))
}
