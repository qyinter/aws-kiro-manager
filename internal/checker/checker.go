// Package checker 是后台任务层：定期巡检 Key 存活、母号耗尽后的预留结算，
// 以及全死自动开号（RunGenerate）。它是唯一会主动改写库存状态的常驻协程。
package checker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"kiro-manager/internal/config"
	"kiro-manager/internal/kiro"
	"kiro-manager/internal/store"
	"kiro-manager/internal/webhook"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 判定一个母号已死需要抽中的连续死亡凭证数，按死因区分：
//
//	baseSampleN    403（无权限）等确证死亡，抽 2 个容错就够。
//	paymentSampleN 402（订阅欠费/失效）。账单侧的 402 有可能只落在个别凭证上，
//	               门槛提到 3 个，避免误杀整个母号的库存。
//
// 402 判死单个凭证的口径跟 403 完全一样，这里只影响母号级别的定罪。
const (
	baseSampleN    = 2
	paymentSampleN = 3
)

type Checker struct {
	store      *store.Store
	stop       chan struct{}
	generating int32
	checking   int32

	// checkKey 是凭证存活检测的注入点，生产上就是 kiro.CheckAPIKey。留这个
	// 接缝是因为 402 判死跨多轮检测，没有它就只能靠真实网络请求验证。
	checkKey func(apiKey, region string, proxy *config.Proxy) (string, string)
}

func NewChecker(s *store.Store) *Checker {
	return &Checker{store: s, stop: make(chan struct{}), checkKey: kiro.CheckAPIKey}
}

func (c *Checker) IsGenerating() bool {
	return atomic.LoadInt32(&c.generating) == 1
}

func (c *Checker) TryGenerate(pool *store.PoolEntry, cnt int) bool {
	if pool == nil || cnt < 1 || cnt > 1000 {
		log.Printf("[监测] 拒绝无效开号任务: count=%d", cnt)
		return false
	}
	if !atomic.CompareAndSwapInt32(&c.generating, 0, 1) {
		return false
	}
	var adminID string
	if err := c.store.DB().QueryRow("SELECT id FROM users WHERE is_admin=1 LIMIT 1").Scan(&adminID); err != nil {
		log.Printf("[监测] 查询管理员失败，取消开号: %v", err)
		atomic.StoreInt32(&c.generating, 0)
		return false
	}
	if adminID == "" {
		atomic.StoreInt32(&c.generating, 0)
		return false
	}
	log.Printf("[监测] 触发开号: %d 个，母号 %s", cnt, pool.ID[:min(12, len(pool.ID))])
	go func() {
		defer atomic.StoreInt32(&c.generating, 0)
		RunGenerate(c.store, adminID, pool, cnt)
	}()
	return true
}

func (c *Checker) Run() {
	var lastCheck time.Time
	wasPaused := c.autoGeneratePaused()
	for {
		select {
		case <-time.After(10 * time.Second):
		case <-c.stop:
			return
		}

		// 暂停时间段结束的瞬间立即补一轮检测，全死时当场触发开号，
		// 不必再等下一个 check_interval（最坏可能晚半小时）。
		// 与定时检测一样受 auto_check 控制，避免关闭自动检测的部署被强制检测。
		paused := c.autoGeneratePaused()
		if wasPaused && !paused && c.autoCheckEnabled() && c.autoGenerateEnabled() {
			log.Println("[监测] 自动开号暂停时间段结束，立即触发一轮检测")
			c.CheckOnce()
			lastCheck = time.Now()
		}
		wasPaused = paused

		interval := c.store.IntSetting("check_interval", 30, 1, 86400)

		if time.Since(lastCheck) < time.Duration(interval)*time.Second {
			continue
		}

		if c.autoCheckEnabled() {
			c.CheckOnce()
			lastCheck = time.Now()
		}
	}
}

func (c *Checker) Stop() { close(c.stop) }

// TryCheck starts one asynchronous detection round. The atomic guard is shared
// by scheduled and manual checks, preventing duplicate detection/generation.
func (c *Checker) TryCheck() bool {
	if !atomic.CompareAndSwapInt32(&c.checking, 0, 1) {
		return false
	}
	go func() {
		defer atomic.StoreInt32(&c.checking, 0)
		c.checkOnce()
	}()
	return true
}

func (c *Checker) CheckOnce() {
	if !atomic.CompareAndSwapInt32(&c.checking, 0, 1) {
		log.Println("[监测] 已有检测任务在运行，跳过重复检测")
		return
	}
	defer atomic.StoreInt32(&c.checking, 0)
	c.checkOnce()
}

func (c *Checker) checkOnce() {
	if c.IsGenerating() {
		log.Println("[监测] 开号中，跳过本轮检测")
		return
	}

	keys, err := c.store.GetActiveKeys()
	if err != nil {
		log.Printf("[监测] 读取存活 Key 失败，本轮停止且不会触发自动开号: %v", err)
		return
	}
	if len(keys) == 0 {
		log.Println("[监测] 无存活 key")
		if !c.autoGenerateEnabled() {
			return
		}
		if c.autoGeneratePaused() {
			log.Println("[监测] 处于自动开号暂停时间段（北京时间），本轮跳过自动开号")
			return
		}
		pool, err := c.store.GetActivePool()
		if err != nil {
			log.Println("[监测] 池中无可用 AK/SK，无法自动开号")
			return
		}
		cnt := c.store.IntSetting("auto_generate_count", 10, 1, 1000)
		c.TryGenerate(pool, cnt)
		return
	}

	// 按母号分组
	poolKeys := map[string][]store.APIKey{}
	for _, k := range keys {
		// 空字符串本身即可作为 map key。不要替换成虚拟 pool ID，
		// 否则后续结算可能把未绑定母号的 Key 当成真实母号。
		poolKeys[k.PoolID] = append(poolKeys[k.PoolID], k)
	}

	region := "us-east-1"
	if r := c.store.Get("default_region"); r != "" {
		region = r
	}
	proxy := c.store.ProxyConfig()

	deadPools := 0
	totalChecked := 0
	var deadPoolIDs []string
	for pid, pkeys := range poolKeys {
		// 抽样上限按最严的那档算（402），实际抽几个由下面的早停决定。
		maxSample := min(paymentSampleN, len(pkeys))
		deadInPool, sampled, paymentDead := 0, 0, 0
		var lastMsg string
		startIdx := int(time.Now().UnixNano()>>16) % len(pkeys)
		for si := 0; si < maxSample; si++ {
			// 403 抽 2 个号就够定罪。402（订阅欠费/失效）要连续 3 个号都是 402
			// 才认母号已死，所以只有「已抽的全死 + 死因里有 402」时才继续往下抽；
			// 其余情况多抽一个既慢又没有意义。
			if si >= baseSampleN && !(deadInPool == sampled && paymentDead > 0) {
				break
			}
			idx := (startIdx + si) % len(pkeys)
			k := pkeys[idx]
			st, msg := c.checkKey(k.KeyValue, region, proxy)
			totalChecked++
			sampled++

			if st == "dead" {
				deadInPool++
				lastMsg = msg
				if kiro.IsPaymentDead(msg) {
					paymentDead++
				}
			}

			// A confirmed 403 applies to the sampled credential itself even when
			// the second sample remains healthy and the whole pool is not exhausted.
			// Otherwise a known-dead inventory row could still be sold. Delivered
			// rows keep their owner while moving to dead.
			var persistErr error
			switch {
			case st == "unknown":
				// Rate limits, network failures and 5xx responses are inconclusive.
				// Preserve the inventory/ownership status and only record diagnostics.
				persistErr = c.store.UpdateKeyCheckMetadata(k.ID, msg)
			case k.Status == "sold":
				persistErr = c.store.UpdateKeyStatusKeepSold(k.ID, st, msg)
			default:
				persistErr = c.store.UpdateKeyStatus(k.ID, st, msg)
			}
			if persistErr != nil {
				log.Printf("[监测] 保存单 Key 检测结果失败 id=%s: %v", k.ID, persistErr)
			}
			time.Sleep(500 * time.Millisecond)
		}

		// 定罪门槛按死因走：死因里出现 402 就要求连续 paymentSampleN 个号，
		// 否则沿用 403 的 baseSampleN。母号 Key 不足门槛数时以实际数量为准——
		// 「它剩下的号全是 402」比「3 个里 3 个」是更强的证据，不该因为凑不满
		// 数字就让这个母号一直挂着 active。
		required := min(baseSampleN, len(pkeys))
		if paymentDead > 0 {
			required = min(paymentSampleN, len(pkeys))
		}
		if deadInPool == sampled && sampled >= required {
			now := time.Now().Format("2006-01-02 15:04:05")
			reason := "母号抽查已死(" + fmt.Sprintf("%d/%d", deadInPool, sampled) + "): " + lastMsg
			label := "未绑定母号"
			var settlements []reservationDeduction
			var stateErr error
			if pid == "" {
				stateErr = c.markUnpooledKeysDead(reason, now)
			} else {
				label = pid[:min(12, len(pid))]
				// 预留结算、Key 失效和母号 exhausted 必须在同一事务中。
				// 否则两步之间用户仍可能买到该母号的 Key，造成直接扣费与
				// 预留结算重复覆盖同一份库存。
				// 预留结算仅在 auto_generate 开启时执行（自动开号会补回库存）；
				// 关闭自动开号时母号死亡只置死 Key 并标记 exhausted，不扣用户预留。
				settlements, stateErr = c.settleAndExhaustPool(pid, reason, now, c.autoGenerateEnabled())
			}
			if stateErr != nil {
				log.Printf("[监测] 标记 %s 死亡失败，本轮保留原状态: %v", label, stateErr)
				continue
			}
			c.logReservationSettlements(pid, settlements)
			log.Printf("[监测] %s 抽查 %d/%d 已死，批量标记 %d 个 key", label, deadInPool, sampled, len(pkeys))
			c.store.AddSysLog("system", "", fmt.Sprintf("%s 已死(%d/%d)，标记 %d 个 key dead", label, deadInPool, sampled, len(pkeys)))
			deadPools++
			if pid != "" {
				deadPoolIDs = append(deadPoolIDs, pid)
			}
		}
	}

	log.Printf("[监测] 抽查 %d 个母号（实际检测 %d 个 Key，总活动记录 %d），%d 个母号已死", len(poolKeys), totalChecked, len(keys), deadPools)

	if deadPools == len(poolKeys) {
		log.Println("[监测] 全部母号已死!")
		webhook.NotifyAllDead(c.store, deadPoolIDs, len(keys))
		if c.autoGenerateEnabled() {
			if c.autoGeneratePaused() {
				log.Println("[监测] 全部母号已死，但处于自动开号暂停时间段（北京时间），本轮跳过自动开号")
				return
			}
			pool, err := c.store.GetActivePool()
			if err != nil {
				log.Println("[监测] 池中无可用 AK/SK，无法自动开号")
				return
			}
			cnt := c.store.IntSetting("auto_generate_count", 10, 1, 1000)
			c.TryGenerate(pool, cnt)
		}
	}
}

func (c *Checker) autoGenerateEnabled() bool {
	v := c.store.Get("auto_generate")
	return v == "true" || v == "1"
}

func (c *Checker) autoCheckEnabled() bool {
	v := c.store.Get("auto_check")
	return v == "true" || v == "1"
}

// 固定 UTC+8 而不是加载 Asia/Shanghai，容器里可能没有 tzdata。
var beijingLoc = time.FixedZone("UTC+8", 8*3600)

// parsePauseWindow 解析 "HH:MM-HH:MM" 为当日分钟数区间。
// 起止相同视为无效（无法区分空窗口和全天窗口）。
func ParsePauseWindow(s string) (start, end int, ok bool) {
	parts := strings.Split(strings.TrimSpace(s), "-")
	if len(parts) != 2 {
		return 0, 0, false
	}
	parse := func(t string) (int, bool) {
		hm := strings.Split(strings.TrimSpace(t), ":")
		if len(hm) != 2 || len(hm[0]) == 0 || len(hm[0]) > 2 || len(hm[1]) != 2 {
			return 0, false
		}
		h, err1 := strconv.Atoi(hm[0])
		m, err2 := strconv.Atoi(hm[1])
		if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
			return 0, false
		}
		return h*60 + m, true
	}
	start, ok1 := parse(parts[0])
	end, ok2 := parse(parts[1])
	if !ok1 || !ok2 || start == end {
		return 0, 0, false
	}
	return start, end, true
}

// pauseWindowContains 判断 cur（当日分钟数）是否落在 [start,end) 内，
// start > end 表示跨零点窗口（如 23:00-07:00）。
func pauseWindowContains(start, end, cur int) bool {
	if start < end {
		return cur >= start && cur < end
	}
	return cur >= start || cur < end
}

// autoGeneratePaused 判断当前北京时间是否处于 auto_generate_pause 配置的
// 暂停时间段内。设置为空或格式非法都视为未启用。
func (c *Checker) autoGeneratePaused() bool {
	start, end, ok := ParsePauseWindow(c.store.Get("auto_generate_pause"))
	if !ok {
		return false
	}
	now := time.Now().In(beijingLoc)
	return pauseWindowContains(start, end, now.Hour()*60+now.Minute())
}

type reservationDeduction struct {
	uid, name                        string
	reserved, pulled, credited       int
	outstanding                      int
	charged, shortfall, balanceAfter int
}

// settleReservedQuotaTx finalizes a dead pool's reservation snapshots using the
// global consumption-offset ledger. Each unsettled snapshot for the pool is
// charged its promised reserved_count minus a global credit: the user's total
// keys pulled from every pool, less the credit already consumed by earlier
// settlements. This makes a key the user actually pulled count against exactly
// one dying pool — physical pool of the key no longer matters — so a user who
// pulled their keys is never charged again for an untouched sibling pool.
//
// It settles ONLY snapshots that already exist — frozen at pool birth by
// SnapshotPoolReservations, or backfilled during migration. Settlement never
// creates a snapshot: minting one here from death-time config would
// retroactively charge users who were added, or had their reserved raised,
// after the pool was opened. The caller owns the transaction and must commit or
// roll it back.
func (c *Checker) settleReservedQuotaTx(tx *sql.Tx, poolID string) ([]reservationDeduction, error) {
	rows, err := tx.Query(
		`SELECT user_id, reserved_count FROM reservation_settlements
		 WHERE pool_id=? AND settled=0`, poolID)
	if err != nil {
		return nil, fmt.Errorf("预留结算查询失败: %w", err)
	}
	var pending []reservationDeduction
	for rows.Next() {
		var d reservationDeduction
		if err := rows.Scan(&d.uid, &d.reserved); err != nil {
			rows.Close()
			return nil, fmt.Errorf("预留结算读取失败: %w", err)
		}
		pending = append(pending, d)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("预留结算读取失败: %w", err)
	}
	rows.Close()

	var committed []reservationDeduction
	for _, d := range pending {
		err := tx.QueryRow("SELECT name FROM users WHERE id=?", d.uid).Scan(&d.name)
		if errors.Is(err, sql.ErrNoRows) {
			// The user was deleted (the delete guard only protects settled rows).
			// Settle the orphan snapshot as a no-op so one missing user can never
			// wedge pool exhaustion — which would stall the whole checker.
			if _, err := tx.Exec(`UPDATE reservation_settlements SET settled=1
				WHERE pool_id=? AND user_id=?`, poolID, d.uid); err != nil {
				return nil, fmt.Errorf("预留结算孤儿快照关闭失败: %w", err)
			}
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("预留结算用户读取失败: %w", err)
		}

		// Total keys the user has ever received, across every pool and every
		// status. Dead keys must count too — a pool death flips its keys to
		// 'dead', and dropping them would shrink the credit and re-charge keys
		// the user already pulled.
		if err := tx.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE user_id=?`, d.uid).Scan(&d.pulled); err != nil {
			return nil, fmt.Errorf("预留结算提取量读取失败: %w", err)
		}
		var usedCredit int
		if err := tx.QueryRow(`SELECT COALESCE(SUM(credited_count),0) FROM reservation_settlements
			WHERE user_id=? AND settled=1`, d.uid).Scan(&usedCredit); err != nil {
			return nil, fmt.Errorf("预留结算抵扣读取失败: %w", err)
		}
		avail := d.pulled - usedCredit
		if avail < 0 {
			avail = 0
		}
		d.credited = d.reserved
		if d.credited > avail {
			d.credited = avail
		}
		d.outstanding = d.reserved - d.credited

		var balance int
		if err := tx.QueryRow("SELECT max_quota FROM users WHERE id=?", d.uid).Scan(&balance); err != nil {
			return nil, fmt.Errorf("预留结算余额读取失败: %w", err)
		}
		if balance < 0 {
			// Old databases may contain invalid negative balances. Never turn that
			// corruption into a negative charge or increase the recorded shortfall.
			balance = 0
		}
		d.charged = d.outstanding
		if d.charged > balance {
			d.charged = balance
		}
		d.shortfall = d.outstanding - d.charged
		d.balanceAfter = balance

		if d.charged > 0 {
			if err := tx.QueryRow(`UPDATE users
				SET max_quota=max_quota-?, used_quota=used_quota+?
				WHERE id=? AND max_quota>=?
				RETURNING max_quota`, d.charged, d.charged, d.uid, d.charged).Scan(&d.balanceAfter); err != nil {
				return nil, fmt.Errorf("预留结算扣款失败: %w", err)
			}
		}

		// pulled_count keeps its original meaning — physical pulls from THIS
		// pool — purely for auditing; the charge itself is driven by
		// credited_count (the global offset actually applied here).
		var pulledThisPool int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM api_keys WHERE pool_id=? AND user_id=?`, poolID, d.uid).Scan(&pulledThisPool); err != nil {
			return nil, fmt.Errorf("预留结算本池提取量读取失败: %w", err)
		}
		if _, err := tx.Exec(`UPDATE reservation_settlements
			SET pulled_count=?,credited_count=?,outstanding_count=?,charged_count=?,shortfall_count=?,balance_after=?,settled=1
			WHERE pool_id=? AND user_id=?`,
			pulledThisPool, d.credited, d.outstanding, d.charged, d.shortfall, d.balanceAfter, poolID, d.uid); err != nil {
			return nil, fmt.Errorf("预留结算更新失败: %w", err)
		}
		committed = append(committed, d)
	}
	return committed, nil
}

// settleAndExhaustPool closes the race between reservation settlement and a
// direct purchase by performing settlement, key invalidation and pool status
// transition in one transaction while holding the purchase lock.
// settle=false 时跳过预留扣费（auto_generate 关闭的部署），仅置死 Key 并标记
// exhausted；两种路径仍共用同一事务与状态冲突保护。
func (c *Checker) settleAndExhaustPool(poolID, reason, now string, settle bool) ([]reservationDeduction, error) {
	c.store.LockPurchase()
	defer c.store.UnlockPurchase()

	tx, err := c.store.DB().Begin()
	if err != nil {
		return nil, fmt.Errorf("母号死亡事务启动失败: %w", err)
	}
	defer tx.Rollback()

	var settlements []reservationDeduction
	if settle {
		settlements, err = c.settleReservedQuotaTx(tx, poolID)
		if err != nil {
			return nil, err
		}
	} else {
		// settle=false (auto_generate off): this deployment never charges
		// reservations, so drop the pool's pending birth snapshots instead of
		// leaving them as orphans on a now-dead pool.
		if _, err := tx.Exec(`DELETE FROM reservation_settlements WHERE pool_id=? AND settled=0`, poolID); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(`UPDATE api_keys SET status='dead',error_msg=?,last_checked=?
		WHERE pool_id=? AND status IN ('active','sold')`, reason, now, poolID); err != nil {
		return nil, err
	}
	res, err := tx.Exec(`UPDATE pool SET status='exhausted',quota_info=? WHERE id=? AND status IN ('active','disabled')`,
		`[{"quota_name":"抽查已死","applied_value":0,"default_value":0,"has_kiro_access":false}]`, poolID)
	if err != nil {
		return nil, err
	}
	if changed, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if changed != 1 {
		return nil, fmt.Errorf("母号状态已变化，取消本轮结算")
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("母号死亡事务提交失败: %w", err)
	}
	return settlements, nil
}

func (c *Checker) markUnpooledKeysDead(reason, now string) error {
	c.store.LockPurchase()
	defer c.store.UnlockPurchase()
	_, err := c.store.DB().Exec(`UPDATE api_keys SET status='dead',error_msg=?,last_checked=?
		WHERE COALESCE(pool_id,'')='' AND status IN ('active','sold')`, reason, now)
	return err
}

// deductReservedQuota is kept as a focused settlement helper for tests and
// administrative recovery. Normal pool-death handling uses settleAndExhaustPool.
// Unlike the production path — which settles only birth-time snapshots — this
// manual helper deliberately snapshots the CURRENT reserved config first, then
// settles it, so an operator can force a settlement even for a pool that never
// recorded a snapshot.
func (c *Checker) DeductReservedQuota(poolID string) error {
	c.store.LockPurchase()
	defer c.store.UnlockPurchase()

	tx, err := c.store.DB().Begin()
	if err != nil {
		return fmt.Errorf("预留结算启动失败: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(store.SnapshotReservationsSQL, poolID+"_", poolID); err != nil {
		return fmt.Errorf("预留快照写入失败: %w", err)
	}
	settlements, err := c.settleReservedQuotaTx(tx, poolID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("预留结算提交失败: %w", err)
	}
	c.logReservationSettlements(poolID, settlements)
	return nil
}

func (c *Checker) logReservationSettlements(poolID string, settlements []reservationDeduction) {
	poolLabel := poolID[:min(12, len(poolID))]
	for _, d := range settlements {
		if d.outstanding == 0 {
			continue
		}
		log.Printf("[监测] 母号死亡结算: 用户 %s 预留 %d, 累计提取 %d, 全局抵扣 %d, 应扣 %d, 实扣 %d, 欠额 %d",
			d.name, d.reserved, d.pulled, d.credited, d.outstanding, d.charged, d.shortfall)
		action := fmt.Sprintf("母号 %s 死亡，预留 %d 全局抵扣 %d，应扣 %d，实扣 %d",
			poolLabel, d.reserved, d.credited, d.outstanding, d.charged)
		if d.shortfall > 0 {
			action += fmt.Sprintf("，余额不足 %d", d.shortfall)
		}
		c.store.AddSysLog("system", d.uid, action)
	}
}

// ── Kiro API Key 存活检测 ────────────────────────────────────────
// 完全对齐 ai-relay-go/internal/amazon_q/client.go 的 TestRequest + CreateStreamReader 链路
// 发最小的 "hi" 请求到 runtime.{region}.kiro.dev/generateAssistantResponse
// 仅 200 → active、403 → dead；429、5xx、网络错误等均为 unknown，保留数据库原状态

func RunGenerate(st *store.Store, userID string, pool *store.PoolEntry, count int) {
	if pool == nil || count < 1 || count > 1000 {
		log.Printf("[开号] 拒绝无效任务: count=%d", count)
		return
	}
	logID, err := st.CreateGenLog(userID, pool.ID, count)
	if err != nil {
		log.Printf("[开号] 创建审计日志失败，任务未启动: %v", err)
		st.AddSysLog("system", userID, fmt.Sprintf("开号任务未启动：创建审计日志失败: %v", err))
		return
	}

	tier := st.Get("subscription_tier")
	if tier == "" {
		tier = "200"
	}

	buf := &strings.Builder{}
	var bufMu sync.Mutex
	logger := func(msg string) {
		log.Println("[开号] " + msg)
		bufMu.Lock()
		buf.WriteString(msg + "\n")
		bufMu.Unlock()
	}
	logSnapshot := func() string {
		bufMu.Lock()
		defer bufMu.Unlock()
		return buf.String()
	}

	proxy := &config.Proxy{
		Host:     st.Get("proxy_host"),
		Port:     st.Get("proxy_port"),
		Username: st.Get("proxy_username"),
		Password: st.Get("proxy_password"),
	}

	prov, err := kiro.NewProvisioner(pool.AccessKey, pool.SecretKey, pool.Region, proxy, logger)
	if err != nil {
		st.UpdateGenLog(logID, "error", err.Error())
		log.Printf("[开号] 初始化失败: %v", err)
		return
	}

	prov.YesCaptchaKey = st.Get("yescaptcha_key")
	prov.APIKeyWorkers = st.IntSetting("apikey_workers", 5, 1, 100)

	logger(fmt.Sprintf("开号模式: %s", config.GenModeLabel(pool.GenMode)))
	results, err := prov.FullFlowMode(count, tier, pool.GenMode)
	if err != nil {
		st.UpdateGenLog(logID, "error", logSnapshot()+"\n错误: "+err.Error())
		log.Printf("[开号] 流程失败: %v", err)
		if strings.Contains(err.Error(), "没有权限") || strings.Contains(err.Error(), "not authorized") || strings.Contains(err.Error(), "母号不可用") {
			// AWS/SSO 开号权限失败不代表已生成的 Kiro Key 全部死亡，不能
			// 使用 exhausted（该状态包含预留结算生命周期语义）。仅禁用
			// 后续开号，管理员恢复权限后仍可重新启用。
			if updateErr := st.UpdatePoolStatus(pool.ID, "disabled"); updateErr != nil {
				log.Printf("[开号] 禁用无权限母号失败: %v", updateErr)
			} else {
				log.Printf("[开号] 已将母号 %s 标记为 disabled (开号无权限)", pool.ID[:min(12, len(pool.ID))])
			}
		}
		return
	}

	if len(prov.Models) > 0 {
		if mj, e := json.Marshal(prov.Models); e != nil {
			log.Printf("[开号] 模型列表序列化失败: %v", e)
		} else if e := st.UpdatePoolMetadata(pool.ID, string(mj)); e != nil {
			log.Printf("[开号] 保存模型列表失败: %v", e)
		} else {
			log.Printf("[开号] 模型列表已保存到池 metadata (%d 个)", len(prov.Models))
		}
	}

	var keys []store.APIKey
	for _, r := range results {
		if r.APIKey == "" {
			continue
		}
		keys = append(keys, store.APIKey{
			Account:       r.Username,
			Password:      r.Password,
			KeyValue:      r.APIKey,
			IssuerURL:     r.StartURL,
			SessionCookie: r.SessionCookie,
		})
	}

	imported := 0
	if len(keys) > 0 {
		var importErr error
		imported, importErr = st.ImportKeys("", pool.ID, keys)
		if importErr != nil {
			msg := fmt.Sprintf("写入 API Key 库失败: %v", importErr)
			st.UpdateGenLog(logID, "error", logSnapshot()+"\n错误: "+msg)
			log.Printf("[开号] %s", msg)
			st.AddSysLog("system", userID, msg)
			return
		}
	}

	st.UpdateGenLog(logID, "done", fmt.Sprintf("成功创建 %d 个账号, %d 个 API Key（实际入库 %d）\n%s", len(results), len(keys), imported, logSnapshot()))
	log.Printf("[开号] 完成: %d 个 API Key，实际入库 %d", len(keys), imported)
	st.AddSysLog("system", userID, fmt.Sprintf("开号完成: %d 账号, %d API Key，实际入库 %d (母号 %s)", len(results), len(keys), imported, pool.ID[:min(12, len(pool.ID))]))

	if imported > 0 {
		// The reservation snapshot is frozen atomically inside ImportKeys at the
		// pool's first stocking, so no separate (non-atomic) snapshot step here.
		webhook.NotifyNewKeys(st, pool.ID, imported)
	}
}
