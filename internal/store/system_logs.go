package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// System logs intentionally have no account foreign key: a deleted account's
// diagnostic timeline must survive deletion. They never store account identity.
const systemLogSchema = `CREATE TABLE IF NOT EXISTS system_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 created_at INTEGER NOT NULL,
 level TEXT NOT NULL,
 category TEXT NOT NULL,
 event TEXT NOT NULL,
 message TEXT NOT NULL,
 account_id INTEGER NOT NULL DEFAULT 0,
 channel TEXT NOT NULL DEFAULT '',
 details TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_system_logs_category ON system_logs(category,id);
CREATE INDEX IF NOT EXISTS idx_system_logs_level ON system_logs(level,id);
CREATE INDEX IF NOT EXISTS idx_system_logs_account ON system_logs(account_id,id);
CREATE INDEX IF NOT EXISTS idx_system_logs_created ON system_logs(created_at);`

type SystemLog struct {
	ID        int64           `json:"id"`
	CreatedAt int64           `json:"created_at"`
	Level     string          `json:"level"`
	Category  string          `json:"category"`
	Event     string          `json:"event"`
	Message   string          `json:"message"`
	AccountID int64           `json:"account_id,omitempty"`
	Channel   string          `json:"channel,omitempty"`
	Details   json.RawMessage `json:"details"`
}

type SystemLogFilter struct {
	Category, Level, Channel string
	AccountID, Before, Since int64
	Limit                    int
}

// SystemLogCoverage exposes only global retention watermarks, never account
// content. A reader can detect a potentially trimmed prefix even if pagination
// returned fewer rows while concurrent writes advanced the retention window.
type SystemLogCoverage struct {
	Count   int64 `json:"count"`
	FirstID int64 `json:"first_id"`
	LastID  int64 `json:"last_id"`
	FirstAt int64 `json:"first_at_ms"`
	LastAt  int64 `json:"last_at_ms"`
}

func (db *DB) SystemLogCoverage(ctx context.Context) (SystemLogCoverage, error) {
	return systemLogCoverage(ctx, db.sql)
}

func systemLogCoverage(ctx context.Context, q systemLogQuery) (SystemLogCoverage, error) {
	var coverage SystemLogCoverage
	err := q.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(MIN(id),0),COALESCE(MAX(id),0),COALESCE(MIN(created_at),0),COALESCE(MAX(created_at),0) FROM system_logs`).Scan(&coverage.Count, &coverage.FirstID, &coverage.LastID, &coverage.FirstAt, &coverage.LastAt)
	return coverage, err
}

func (db *DB) InitSystemLogs(ctx context.Context) error {
	_, err := db.sql.ExecContext(ctx, systemLogSchema)
	return err
}

func (db *DB) AppendSystemLogs(ctx context.Context, entries []SystemLog) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, item := range entries {
		if _, err = tx.ExecContext(ctx, `INSERT INTO system_logs(created_at,level,category,event,message,account_id,channel,details) VALUES(?,?,?,?,?,?,?,?)`,
			item.CreatedAt, item.Level, item.Category, item.Event, item.Message, item.AccountID, item.Channel, string(item.Details)); err != nil {
			return err
		}
	}
	// Both bounds apply across restarts. This table never grows with account IDs.
	if _, err = tx.ExecContext(ctx, `DELETE FROM system_logs WHERE created_at < ? OR id <= COALESCE((SELECT id FROM system_logs ORDER BY id DESC LIMIT 1 OFFSET 10000),0)`, time.Now().Add(-7*24*time.Hour).UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

type systemLogQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func systemLogWhere(f SystemLogFilter) ([]string, []any) {
	where, args := []string{"created_at>=?"}, []any{time.Now().Add(-7 * 24 * time.Hour).UnixMilli()}
	for _, pair := range [][2]string{{"category", f.Category}, {"level", f.Level}, {"channel", f.Channel}} {
		if pair[1] != "" {
			where = append(where, pair[0]+"=?")
			args = append(args, pair[1])
		}
	}
	for _, part := range []struct {
		sql   string
		value int64
	}{{"account_id=?", f.AccountID}, {"id<?", f.Before}, {"created_at>=?", f.Since}} {
		if part.value > 0 {
			where = append(where, part.sql)
			args = append(args, part.value)
		}
	}
	return where, args
}

func (db *DB) ListSystemLogs(ctx context.Context, f SystemLogFilter) ([]SystemLog, error) {
	where, args := systemLogWhere(f)
	return listSystemLogRows(ctx, db.sql, f, where, args)
}

func listSystemLogRows(ctx context.Context, q systemLogQuery, f SystemLogFilter, where []string, args []any) ([]SystemLog, error) {
	if f.Limit < 1 || f.Limit > 200 {
		return nil, fmt.Errorf("invalid log limit")
	}
	args = append(args, f.Limit)
	rows, err := q.QueryContext(ctx, `SELECT id,created_at,level,category,event,message,account_id,channel,details FROM system_logs WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SystemLog, 0)
	for rows.Next() {
		var item SystemLog
		var details string
		if err := rows.Scan(&item.ID, &item.CreatedAt, &item.Level, &item.Category, &item.Event, &item.Message, &item.AccountID, &item.Channel, &details); err != nil {
			return nil, err
		}
		item.Details = json.RawMessage(details)
		out = append(out, item)
	}
	return out, rows.Err()
}

// ReadSystemLogsSnapshot binds the page, total match count and watermarks to one
// database snapshot. Pagination clients can then detect retention races or gaps.
func (db *DB) ReadSystemLogsSnapshot(ctx context.Context, f SystemLogFilter) ([]SystemLog, SystemLogCoverage, int64, error) {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return nil, SystemLogCoverage{}, 0, err
	}
	defer tx.Rollback()
	where, args := systemLogWhere(f)
	rows, err := listSystemLogRows(ctx, tx, f, where, args)
	if err != nil {
		return nil, SystemLogCoverage{}, 0, err
	}
	coverage, err := systemLogCoverage(ctx, tx)
	if err != nil {
		return nil, coverage, 0, err
	}
	var matches int64
	if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM system_logs WHERE "+strings.Join(where, " AND "), args...).Scan(&matches); err != nil {
		return nil, coverage, 0, err
	}
	return rows, coverage, matches, tx.Commit()
}
