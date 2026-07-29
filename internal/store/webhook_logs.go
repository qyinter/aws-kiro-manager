package store

import (
	"fmt"

	"kiro-manager/internal/idgen"
)

// WebhookLog 是一次 webhook 投递尝试的完整记录：同一事件重试 3 次就有 3 行，
// 排查「用户说收到重复通知」时按 event_id 聚合即可还原每一次真实投递。
type WebhookLog struct {
	ID string `json:"id"`
	// PoolID 是触发本次通知的母号；全死事件可能涉及多个母号，用逗号连接。
	// 测试推送为空。
	PoolID     string `json:"pool_id"`
	Event      string `json:"event"`
	EventID    string `json:"event_id"`
	UserID     string `json:"user_id"`
	UserName   string `json:"user_name"`
	Target     string `json:"target"`
	Attempt    int    `json:"attempt"`
	Status     string `json:"status"` // ok / fail
	Error      string `json:"error"`
	DurationMs int    `json:"duration_ms"`
	Payload    string `json:"payload"`
	CreatedAt  string `json:"created_at"`
}

func (s *Store) AddWebhookLog(l WebhookLog) error {
	_, err := s.db.Exec(`INSERT INTO webhook_logs
		(id,pool_id,event,event_id,user_id,user_name,target,attempt,status,error,duration_ms,payload)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		idgen.ID(), l.PoolID, l.Event, l.EventID, l.UserID, l.UserName, l.Target,
		l.Attempt, l.Status, l.Error, l.DurationMs, l.Payload)
	return err
}

// ListWebhookLogsPage 按母号 / 事件类型过滤取一页投递记录。
// pool_id 列存的可能是逗号连接的多个母号，所以用包一层逗号的 LIKE 匹配，
// 单母号与多母号两种存法都能命中；表很小，扫描代价可以接受。
func (s *Store) ListWebhookLogsPage(poolID, event string, p Page) ([]WebhookLog, int, error) {
	where := " WHERE 1=1"
	args := []any{}
	if poolID != "" {
		where += " AND (','||pool_id||',') LIKE ('%,'||?||',%')"
		args = append(args, poolID)
	}
	if event != "" {
		where += " AND event=?"
		args = append(args, event)
	}

	var total int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM webhook_logs"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count webhook logs: %w", err)
	}
	rows, err := s.db.Query(`SELECT id,pool_id,event,event_id,user_id,user_name,target,
			attempt,status,error,duration_ms,payload,created_at
		FROM webhook_logs`+where+
		` ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?`,
		append(args, p.Size, p.Offset())...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []WebhookLog{}
	for rows.Next() {
		var l WebhookLog
		if err := rows.Scan(&l.ID, &l.PoolID, &l.Event, &l.EventID, &l.UserID, &l.UserName,
			&l.Target, &l.Attempt, &l.Status, &l.Error, &l.DurationMs, &l.Payload, &l.CreatedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, l)
	}
	return out, total, rows.Err()
}
