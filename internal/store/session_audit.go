package store

import (
	"context"
	"database/sql"
)

// SessionEvent contains local metadata only. Never add session blobs, identity,
// proxy addresses or authorization material to this observer boundary.
type SessionEvent struct {
	AccountID int64
	Action    string
	Reason    string
	ExpiresAt int64
	Rows      int64 // -1 means the driver did not report a count.
	Outcome   string
}

type SessionObserver func(context.Context, SessionEvent)

// SetSessionObserver is installed before serving requests. The callback must
// only enqueue metadata; it must not query this DB or perform network I/O.
func (db *DB) SetSessionObserver(observer SessionObserver) {
	db.sessionObserver.Store(&observer)
}

func (db *DB) observeSession(ctx context.Context, event SessionEvent) {
	if observer := db.sessionObserver.Load(); observer != nil && *observer != nil {
		(*observer)(ctx, event)
	}
}

func (db *DB) observeSessionWrite(ctx context.Context, accountID int64, action, reason string, expiresAt int64, result sql.Result, err error) {
	event := SessionEvent{AccountID: accountID, Action: action, Reason: reason, ExpiresAt: expiresAt, Rows: -1, Outcome: "failed"}
	if err == nil {
		event.Outcome = "unknown"
		if result != nil {
			if rows, countErr := result.RowsAffected(); countErr == nil {
				event.Rows = rows
				event.Outcome = "committed"
				if rows == 0 {
					event.Outcome = "unchanged"
				}
			}
		}
	}
	db.observeSession(ctx, event)
}

// Emit after commit, never from inside an open transaction. Observing a
// replacement must neither commit early nor report a rolled-back delete.
func (db *DB) commitSessionChanges(ctx context.Context, tx *sql.Tx, events ...SessionEvent) error {
	err := tx.Commit()
	for _, event := range events {
		event.Outcome = "committed"
		if event.Rows == 0 {
			event.Outcome = "unchanged"
		}
		if event.Rows < 0 {
			event.Outcome = "unknown"
		}
		if err != nil {
			event.Outcome = "failed"
		}
		db.observeSession(ctx, event)
	}
	return err
}

// A count is local metadata, never the contents of an authorization row.
func sessionDeletion(accountID int64, reason string, result sql.Result) SessionEvent {
	event := SessionEvent{AccountID: accountID, Action: "delete", Reason: reason, Rows: -1}
	if result != nil {
		if n, err := result.RowsAffected(); err == nil {
			event.Rows = n
		}
	}
	return event
}

// Account deletes cascade to sessions. Count inside the same transaction, before
// deleting the account; failed transactions never emit a committed deletion.
func countCascadeSessions(ctx context.Context, tx *sql.Tx, accountID int64, reason string) SessionEvent {
	event := sessionDeletion(accountID, reason, nil)
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE wechat_account_id=?", accountID).Scan(&event.Rows); err != nil {
		event.Rows = -1
	}
	return event
}
