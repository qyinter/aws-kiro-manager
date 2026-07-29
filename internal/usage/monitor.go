// Package usage 采样每个已出库 Key 的额度消耗，维护滚动窗口统计，
// 并在超过阈值时吊销并轮换 Key。
package usage

import (
	"encoding/json"
	"fmt"
	"kiro-manager/internal/config"
	"kiro-manager/internal/kiro"
	"kiro-manager/internal/sso"
	"kiro-manager/internal/store"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ── API Key 点数消耗滚动监控 ────────────────────────────────────────
// 对每个存活 Key，每 1 分钟查询一次 getUsageLimits，把累计消耗写入最近
// 5 分钟的滚动窗口；相邻采样的差值即每分钟消耗，据此算出窗口内的
// 峰值（单分钟最高消耗）与平均每分钟消耗。

const (
	usageSampleInterval = time.Minute // 采样间隔：1 分钟
	usageWindowMinutes  = 5           // 滚动窗口时长：5 分钟
	// 6 个采样点最多能形成 5 段 1 分钟增量，正好覆盖 5 分钟窗口。
	// 采样偶有抖动时多留 3 个点做缓冲。
	usageWindowCap = usageWindowMinutes + 3
	// 判定超额轮换所需的最少采样点数：n 个点只覆盖 n-1 分钟，
	// 需要 usageWindowMinutes+1 个点才真正覆盖完整的 5 分钟窗口。
	usageRevokeMinSamples = usageWindowMinutes + 1
)

// 候选区域：与参考实现 ValidateApiKey 一致，逐个探测直到命中。
var usageRegionCandidates = []string{"us-east-1", "eu-central-1", "eu-north-1"}

// usageSample 是一次采样点：采样时刻 + 该时刻的累计消耗。
type usageSample struct {
	at   time.Time
	used float64
}

// keyUsageWindow 维护单个 Key 最近 usageWindowMinutes 分钟的采样窗口。
// 由 Monitor.mu 保护。
type keyUsageWindow struct {
	samples []usageSample // 时间升序
	region  string        // 上次成功查询的区域，命中后固定
	lastMax float64       // 最近一次额度上限（含赠送额度）
	lastErr string        // 最近一次采样错误（成功后清空）
	lastAt  time.Time     // 最近一次成功采样时刻
}

// append 追加一个采样点并裁剪掉超出窗口时长的旧点。
func (w *keyUsageWindow) append(s usageSample) {
	w.samples = append(w.samples, s)
	cutoff := s.at.Add(-usageWindowMinutes * time.Minute)
	drop := 0
	for drop < len(w.samples) && w.samples[drop].at.Before(cutoff) {
		drop++
	}
	if drop > 0 {
		w.samples = w.samples[drop:]
	}
	if len(w.samples) > usageWindowCap {
		w.samples = w.samples[len(w.samples)-usageWindowCap:]
	}
}

// stats 计算窗口内的峰值/平均每分钟消耗、总消耗与跨度分钟数。
// 相邻采样差值为负（额度重置、跨日 reset）时按 0 处理，避免负速率。
func (w *keyUsageWindow) stats() (peak, avg, windowUsed, windowMinutes float64, samples int) {
	samples = len(w.samples)
	if samples < 2 {
		return 0, 0, 0, 0, samples
	}
	for i := 1; i < samples; i++ {
		dt := w.samples[i].at.Sub(w.samples[i-1].at).Minutes()
		if dt <= 0 {
			continue
		}
		delta := w.samples[i].used - w.samples[i-1].used
		if delta < 0 {
			delta = 0
		}
		if perMin := delta / dt; perMin > peak {
			peak = perMin
		}
	}
	first, last := w.samples[0], w.samples[samples-1]
	windowMinutes = last.at.Sub(first.at).Minutes()
	windowUsed = last.used - first.used
	if windowUsed < 0 {
		windowUsed = 0
	}
	if windowMinutes > 0 {
		avg = windowUsed / windowMinutes
	}
	return
}

// KeyStats 是单个 Key 的对外消耗统计快照。
type KeyStats struct {
	KeyID         string  `json:"key_id"`
	UserID        string  `json:"user_id"`
	UserName      string  `json:"user_name,omitempty"`
	PoolID        string  `json:"pool_id"`
	Region        string  `json:"region"`
	Samples       int     `json:"samples"`
	CurrentUsed   float64 `json:"current_used"`   // 最新累计消耗
	UsageLimit    float64 `json:"usage_limit"`    // 额度上限（含赠送额度）
	Remaining     float64 `json:"remaining"`      // 剩余额度
	PeakPerMin    float64 `json:"peak_per_min"`   // 5 分钟内单分钟峰值消耗
	AvgPerMin     float64 `json:"avg_per_min"`    // 5 分钟平均每分钟消耗
	WindowUsed    float64 `json:"window_used"`    // 窗口内总消耗
	WindowMinutes float64 `json:"window_minutes"` // 窗口实际跨度（分钟）
	UpdatedAt     string  `json:"updated_at"`     // 最近成功采样时间
	Error         string  `json:"error,omitempty"`
}

// Monitor 后台按固定间隔采样所有存活 Key 的额度消耗。
type Monitor struct {
	store    *store.Store
	stop     chan struct{}
	mu       sync.Mutex
	windows  map[string]*keyUsageWindow // key: api_keys.id
	revoking sync.Map                   // key id -> struct{}, 正在轮换中防止重复
}

func NewMonitor(s *store.Store) *Monitor {
	return &Monitor{
		store:   s,
		stop:    make(chan struct{}),
		windows: map[string]*keyUsageWindow{},
	}
}

func (m *Monitor) Stop() { close(m.stop) }

// IsRotating 报告某个 Key 是否正被超额自动轮换占用。手动吊销要避开它，
// 否则两条路径会同时对同一个远端 Key 发 DeleteApiKey。
func (m *Monitor) IsRotating(keyID string) bool {
	if m == nil {
		return false
	}
	_, ok := m.revoking.Load(keyID)
	return ok
}

// ForgetKey 丢弃某个 Key 的采样窗口。Key 被手动吊销后立即调用，
// 免得下一轮采样前列表里还挂着它的历史均值。
// MarkRotating 把 Key 标记为「轮换中」。轮换本身由监控内部触发，这里对外暴露
// 是为了让上层（以及测试）能表达「这个 Key 正在被系统处理，别再动它」。
func (m *Monitor) MarkRotating(keyID string) { m.revoking.Store(keyID, struct{}{}) }

func (m *Monitor) ForgetKey(keyID string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	delete(m.windows, keyID)
	m.mu.Unlock()
}

// Run 启动采样循环：先立即采一轮，随后每 usageSampleInterval 采一轮。
func (m *Monitor) Run() {
	m.sampleRound()
	m.checkRevokeThreshold()
	ticker := time.NewTicker(usageSampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.sampleRound()
			m.checkRevokeThreshold()
		case <-m.stop:
			return
		}
	}
}

// enabled 判断是否启用监控。默认开启，仅显式设为 false/0 时关闭，
// 便于运维在不改代码的情况下停掉这条每分钟对外的查询链路。
func (m *Monitor) enabled() bool {
	v := strings.TrimSpace(m.store.Get("usage_monitor"))
	return v != "false" && v != "0"
}

func (m *Monitor) defaultRegion() string {
	if r := strings.TrimSpace(m.store.Get("default_region")); r != "" {
		return r
	}
	return "us-east-1"
}

func (m *Monitor) sampleRound() {
	if !m.enabled() {
		return
	}
	keys, err := m.store.GetSoldKeys()
	if err != nil {
		log.Printf("[额度监控] 读取已出库 Key 失败，本轮跳过: %v", err)
		return
	}

	// 清理已不再存活（已删/已死）的 Key 窗口，避免内存无限增长。
	live := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		live[k.ID] = struct{}{}
	}
	m.mu.Lock()
	for id := range m.windows {
		if _, ok := live[id]; !ok {
			delete(m.windows, id)
		}
	}
	m.mu.Unlock()

	if len(keys) == 0 {
		return
	}

	log.Printf("[额度监控] 开始采样: %d 个已出库 Key", len(keys))
	start := time.Now()

	poolRegion := m.poolRegions()
	defaultRegion := m.defaultRegion()
	now := time.Now()

	proxy := m.store.ProxyConfig()

	workers := m.store.IntSetting("usage_monitor_workers", 20, 1, 50)
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var okCount, errCount int32
	for _, k := range keys {
		wg.Add(1)
		sem <- struct{}{}
		go func(k store.APIKey) {
			defer wg.Done()
			defer func() { <-sem }()
			if m.sampleKey(k, poolRegion, defaultRegion, now, proxy) {
				atomic.AddInt32(&okCount, 1)
			} else {
				atomic.AddInt32(&errCount, 1)
			}
		}(k)
	}
	wg.Wait()

	log.Printf("[额度监控] 采样完成: 成功=%d 失败=%d 耗时=%s", okCount, errCount, time.Since(start).Round(time.Millisecond))

	// 收集每个 key 的平均消耗用于落库
	avgs := make(map[string]float64)
	m.mu.Lock()
	for id, w := range m.windows {
		_, avg, _, _, n := w.stats()
		if n >= 2 {
			avgs[id] = avg
		}
	}
	m.mu.Unlock()

	// 持久化最近一次平均消耗：窗口清空（如 Key 被判死）后列表仍能回退显示。
	if err := m.store.SaveKeyUsageAvgs(avgs); err != nil {
		log.Printf("[额度监控] 持久化平均消耗失败: %v", err)
	}
}

// sampleKey 采样单个 Key：优先用上次命中的区域，其次是母号区域/默认区域，
// 失败再逐个探测候选区域。成功后固定该区域，减少后续无谓探测。
func (m *Monitor) sampleKey(k store.APIKey, poolRegion map[string]string, defaultRegion string, now time.Time, proxy *config.Proxy) bool {
	m.mu.Lock()
	win := m.windows[k.ID]
	if win == nil {
		win = &keyUsageWindow{}
		m.windows[k.ID] = win
	}
	region := win.region
	m.mu.Unlock()

	if region == "" {
		if r := poolRegion[k.PoolID]; r != "" {
			region = r
		} else {
			region = defaultRegion
		}
	}

	limits, usedRegion, err := fetchUsageWithFallback(k.KeyValue, region, proxy)

	m.mu.Lock()
	defer m.mu.Unlock()
	if err != nil {
		win.lastErr = err.Error()
		return false
	}
	used, max, ok := limits.AgenticUsage()
	if !ok {
		win.lastErr = "额度响应无 AGENTIC_REQUEST 条目"
		return false
	}
	win.lastErr = ""
	win.region = usedRegion
	win.lastMax = max
	win.lastAt = now
	win.append(usageSample{at: now, used: used})
	return true
}

// fetchUsageWithFallback 先试首选区域，失败后逐个探测候选区域，
// 返回命中的额度数据与实际区域。全部失败时返回最后一次错误。
func fetchUsageWithFallback(apiKey, preferred string, proxy *config.Proxy) (*kiro.UsageLimits, string, error) {
	// 每次调用生成独立 sessionId，20 个并发各走不同 IP
	var httpClient *http.Client
	if proxy != nil {
		httpClient = config.HTTPClient(proxy.WithSession())
	}
	tried := map[string]bool{}
	var lastErr error
	try := func(region string) (*kiro.UsageLimits, bool) {
		if region == "" || tried[region] {
			return nil, false
		}
		tried[region] = true
		limits, err := kiro.FetchUsageWithClient(apiKey, region, httpClient)
		if err != nil {
			lastErr = err
			return nil, false
		}
		return limits, true
	}

	if limits, ok := try(preferred); ok {
		return limits, preferred, nil
	}
	for _, r := range usageRegionCandidates {
		if limits, ok := try(r); ok {
			return limits, r, nil
		}
	}
	if lastErr == nil {
		lastErr = errNoUsageRegion
	}
	return nil, "", lastErr
}

var errNoUsageRegion = errUsage("所有候选区域额度查询失败")

type errUsage string

func (e errUsage) Error() string { return string(e) }

// Snapshot 返回当前所有 Key 的消耗统计，按峰值从高到低排序。
func (m *Monitor) Snapshot() []KeyStats {
	// Key 元数据（用户/母号）与用户名映射，独立于窗口锁读取。
	keys, _ := m.store.GetActiveKeys()
	meta := make(map[string]store.APIKey, len(keys))
	for _, k := range keys {
		meta[k.ID] = k
	}
	names := m.userNames()

	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]KeyStats, 0, len(m.windows))
	for id, w := range m.windows {
		peak, avg, windowUsed, windowMinutes, n := w.stats()
		st := KeyStats{
			KeyID:         id,
			Region:        w.region,
			Samples:       n,
			UsageLimit:    w.lastMax,
			PeakPerMin:    peak,
			AvgPerMin:     avg,
			WindowUsed:    windowUsed,
			WindowMinutes: windowMinutes,
			Error:         w.lastErr,
		}
		if len(w.samples) > 0 {
			last := w.samples[len(w.samples)-1]
			st.CurrentUsed = last.used
			st.Remaining = w.lastMax - last.used
		}
		if !w.lastAt.IsZero() {
			st.UpdatedAt = w.lastAt.Format("2006-01-02 15:04:05")
		}
		if k, ok := meta[id]; ok {
			st.UserID = k.UserID
			st.PoolID = k.PoolID
			st.UserName = names[k.UserID]
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PeakPerMin != out[j].PeakPerMin {
			return out[i].PeakPerMin > out[j].PeakPerMin
		}
		return out[i].KeyID < out[j].KeyID
	})
	return out
}

func (m *Monitor) poolRegions() map[string]string {
	out := map[string]string{}
	rows, err := m.store.DB().Query("SELECT id, region FROM pool")
	if err != nil {
		log.Printf("[额度监控] 读取母号区域失败: %v", err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, region string
		if rows.Scan(&id, &region) == nil {
			out[id] = region
		}
	}
	return out
}

func (m *Monitor) userNames() map[string]string {
	out := map[string]string{}
	rows, err := m.store.DB().Query("SELECT id, name FROM users")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if rows.Scan(&id, &name) == nil {
			out[id] = name
		}
	}
	return out
}

// ── 超额自动轮换 ──────────────────────────────────────────────────

func (m *Monitor) revokeThreshold() float64 {
	v := strings.TrimSpace(m.store.Get("usage_revoke_threshold"))
	if v == "" {
		return 0
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		return 0
	}
	return f
}

func (m *Monitor) checkRevokeThreshold() {
	threshold := m.revokeThreshold()
	if threshold <= 0 {
		return
	}

	m.mu.Lock()
	type candidate struct {
		keyID     string
		avgPerMin float64
	}
	var candidates []candidate
	for id, w := range m.windows {
		_, avg, _, _, n := w.stats()
		if n >= usageRevokeMinSamples && avg > threshold {
			candidates = append(candidates, candidate{keyID: id, avgPerMin: avg})
		}
	}
	m.mu.Unlock()

	if len(candidates) == 0 {
		return
	}

	proxy := m.store.ProxyConfig()
	yesCaptchaKey := m.store.Get("yescaptcha_key")

	for _, c := range candidates {
		if _, loaded := m.revoking.LoadOrStore(c.keyID, struct{}{}); loaded {
			continue
		}
		go func(keyID string, avg float64) {
			defer m.revoking.Delete(keyID)
			m.revokeAndRotateKey(keyID, avg, proxy, yesCaptchaKey)
		}(c.keyID, c.avgPerMin)
	}
}

func (m *Monitor) revokeAndRotateKey(keyID string, avgPerMin float64, proxy *config.Proxy, yesCaptchaKey string) {
	lg := func(msg string) { log.Println("[轮换] " + msg) }

	var account, password, issuerURL, sessionCookie, userID, poolID string
	err := m.store.DB().QueryRow(
		`SELECT account, password, issuer_url, COALESCE(session_cookie,''), user_id, pool_id
			 FROM api_keys WHERE id=? AND status='sold'`, keyID).Scan(&account, &password, &issuerURL, &sessionCookie, &userID, &poolID)
	if err != nil {
		lg(fmt.Sprintf("读取 Key %s 信息失败: %v", keyID[:min(12, len(keyID))], err))
		return
	}

	lg(fmt.Sprintf("Key %s (用户=%s) 平均消耗 %.2f/分钟 > 阈值，开始轮换...", keyID[:min(12, len(keyID))], userID[:min(12, len(userID))], avgPerMin))

	if account == "" || password == "" || issuerURL == "" {
		lg("缺少账号/密码/issuerURL，无法轮换 Key")
		return
	}
	var oldSession sso.SessionCookieInfo
	if sessionCookie == "" || json.Unmarshal([]byte(sessionCookie), &oldSession) != nil || oldSession.KeyID == "" {
		lg("缺少有效 session/key_id，保留旧 Key 不动")
		return
	}

	// 1. 先远端吊销旧 Key；失败时数据库和监控窗口都保持不变。
	if err := sso.RevokeAPIKeyByKeyID(oldSession.KeyID, sessionCookie, proxy, lg); err != nil {
		lg(fmt.Sprintf("吊销旧 Key 失败，保留监控，下一轮重试: %v", err))
		return
	}

	// 2. 使用同一账号创建一个新 Key。新记录只继承账号资料和母号，
	// 所属、订单、状态和平均消耗均按新库存初始化。
	result, err := sso.CreateAPIKeyForUserFull(account, password, issuerURL, password,
		oldSession.ProfileArn, oldSession.Region, yesCaptchaKey, proxy, lg)
	if err != nil {
		lg(fmt.Sprintf("旧 Key 已吊销，但创建新 Key 失败: %v", err))
		return
	}
	newSessJSON, err := json.Marshal(result.Session)
	if err != nil {
		lg(fmt.Sprintf("旧 Key 已吊销，但序列化新 session 失败: %v", err))
		return
	}
	newKeyID, err := m.store.FinalizeUsageRotation(keyID, store.APIKey{
		Account: account, Password: password, KeyValue: result.RawKey,
		IssuerURL: issuerURL, SessionCookie: string(newSessJSON), PoolID: poolID,
	}, avgPerMin)
	if err != nil {
		lg(fmt.Sprintf("旧 Key 已吊销，但保存轮换结果失败: %v", err))
		return
	}

	// 清除旧 key 的监控窗口
	m.mu.Lock()
	delete(m.windows, keyID)
	m.mu.Unlock()

	lg(fmt.Sprintf("轮换完成: 旧=%s → 新=%s 用户=%s",
		keyID[:min(12, len(keyID))],
		newKeyID[:min(12, len(newKeyID))],
		userID[:min(12, len(userID))]))
}
