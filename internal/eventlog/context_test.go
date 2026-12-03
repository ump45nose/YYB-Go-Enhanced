package eventlog

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"yyb_go/internal/store"
)

func TestAuditContextAndFieldsDoNotPersistUnboundedInputs(t *testing.T) {
	runID := "12345678-1234-4234-9234-123456789abc"
	ctx := WithOperation(context.Background(), runID)
	if got := (Fields{}).WithContext(ctx).runDigest; got != "c16c54a9bb0bf17ef93ce43a4f824e2582fd7ce5200deed28271569eac20c8bb" {
		t.Fatal("cross-language audit digest contract changed")
	}
	first, same := (Fields{}).WithContext(ctx), (Fields{}).WithContext(EnsureOperation(ctx))
	if !safeTraceID.MatchString(first.operationID) || !safeDigest.MatchString(first.runDigest) || first.runDigest == runID || same.operationID != first.operationID {
		t.Fatal("lost local operation correlation")
	}
	if bad := (Fields{}).WithContext(WithOperation(ctx, "private-token")); bad.runDigest != "" || bad.operationID == first.operationID {
		t.Fatal("untrusted run ID accepted or independent operation reused")
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "logs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	l, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	l.Emit("session.changed", Fields{SourceSHA: "private-token", operationID: "private-token", runDigest: "private-token", SessionAction: "private-token", SessionReason: "private-token", Outcome: "private-token", ExpiresAt: -1, Rows: -999})
	l.Emit("session.changed", Fields{SessionAction: "save", SessionReason: "native_replace", Outcome: "committed", ExpiresAt: 123, Rows: 1}.WithContext(ctx))
	l.Close()
	rows, err := db.ListSystemLogs(context.Background(), store.SystemLogFilter{Limit: 10})
	if err != nil || len(rows) != 2 {
		t.Fatal("missing audit records", err)
	}
	for _, row := range rows {
		if strings.Contains(string(row.Details), "private-token") || strings.Contains(string(row.Details), runID) {
			t.Fatal("unsafe audit field persisted")
		}
	}
	var got struct {
		OperationID   string `json:"operation_id"`
		RunDigest     string `json:"run_digest"`
		SessionReason string `json:"session_reason"`
	}
	if err := json.Unmarshal(rows[0].Details, &got); err != nil || got.OperationID != first.operationID || got.RunDigest != first.runDigest || got.SessionReason != "native_replace" {
		t.Fatal("safe audit correlation missing", err)
	}
}

func TestAuditFlushReportsStorageFailuresEvenWhenNoRowWasSaved(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "failed.db"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	db.Close()
	l.Emit("system.started", Fields{})
	if err := l.Flush(context.Background()); err == nil {
		t.Fatal("failed batch was reported as flushed")
	}
	l.Close()
	if err := l.Flush(context.Background()); err == nil {
		t.Fatal("terminal persistence failure hidden by closed logger")
	}
	health := l.Health()
	if health["storage_failures"].(uint64) == 0 || health["last_storage_failure_ms"].(int64) == 0 {
		t.Fatal("lost batch is not observable")
	}
}
