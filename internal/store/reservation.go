package store

import "database/sql"

type RowQuerier interface {
	QueryRow(query string, args ...interface{}) *sql.Row
}

// reservedOutstandingForOthers returns reservation units in one pool that
// still belong to other users. A buyer may consume their own reservation and
// public stock, but can never consume another user's unfulfilled reservation.
//
// By deliberate decision this lock reads the LIVE users.reserved, while death
// settlement reads the frozen per-pool snapshot (reservation_settlements). The
// two intentionally diverge: locking is real-time inventory management (setting
// a reservation must protect the current pool immediately), whereas billing is
// frozen at pool birth so later reserved edits cannot retroactively change an
// old pool's charge. The known edge cases (lowering reserved frees inventory yet
// still bills the snapshot; a late reserver locks but is not settled) are an
// accepted trade-off — do not "reconcile" them without revisiting that choice.
//
// Users whose balance (max_quota) is exhausted are excluded: they can never
// complete a purchase, so their reservation would otherwise lock keys nobody can
// ever pull — starving buyers who still have balance. With that phantom lock
// gone, the remaining reserved buyers compete for the pool first-come-first-served.
func ReservedOutstandingForOthers(q RowQuerier, poolID, buyerID string) (int, error) {
	var outstanding int
	err := q.QueryRow(`SELECT COALESCE(SUM(
		CASE WHEN MAX(MIN(u.reserved,u.max_purchase),0) > COALESCE(pulled.cnt,0)
		THEN MAX(MIN(u.reserved,u.max_purchase),0)-COALESCE(pulled.cnt,0) ELSE 0 END),0)
		FROM users u
		LEFT JOIN (
			SELECT user_id,COUNT(*) AS cnt FROM api_keys
			WHERE pool_id=? AND user_id<>'' AND user_id IS NOT NULL
			GROUP BY user_id
		) pulled ON pulled.user_id=u.id
		WHERE u.is_admin=0 AND u.reserved>0 AND u.max_quota>0 AND u.id<>?`, poolID, buyerID).Scan(&outstanding)
	return outstanding, err
}

// reservedOutstandingAll returns all unfulfilled reservation units in a pool.
// Administrative export paths must preserve these units as well; otherwise an
// admin export could consume locked inventory and the user could still be
// charged for it when the pool dies.
func ReservedOutstandingAll(q RowQuerier, poolID string) (int, error) {
	return ReservedOutstandingForOthers(q, poolID, "")
}
