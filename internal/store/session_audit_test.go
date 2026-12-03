package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSessionAuditReportsOnlyCommittedLocalChanges(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	acc, err := db.UpsertAccount(ctx, "private-identity", "private-buffer", nil, nil, nil, nil, map[string]any{"private-token": "private-value"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var events []SessionEvent
	db.SetSessionObserver(func(_ context.Context, e SessionEvent) { events = append(events, e) })
	expiry := time.Now().Add(time.Hour).Unix()
	if err := db.PutSessionForAccount(ctx, acc, 123, map[string]any{"private-session": "private-key"}, expiry, "http://private-proxy"); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Outcome != "committed" || events[0].Reason != "put_account_session" || events[0].ExpiresAt != expiry {
		t.Fatalf("missing committed save: %+v", events)
	}
	if _, err := db.ApplyCredentialRefresh(ctx, acc, "new-private-buffer", map[string]any{"private-token": "new-private-value"}, "alive"); err != nil {
		t.Fatal(err)
	}
	before := len(events)
	if applied, err := db.ApplyCredentialRefresh(ctx, acc, "", nil, "expired"); err != nil || applied {
		t.Fatal("stale expiration accepted", err)
	}
	if len(events) != before {
		t.Fatal("rolled-back or unmatched replacement reported a session delete")
	}
	current, err := db.GetAccount(ctx, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := db.ApplyCredentialRefresh(ctx, current, "", nil, "expired"); err != nil || !applied {
		t.Fatal("expiration failed", err)
	}
	if got := events[len(events)-1]; got.Reason != "credential_replace" || got.Outcome != "committed" || got.Action != "delete" {
		t.Fatalf("missing expiration cause: %+v", got)
	}
	if _, err := db.GetSession(ctx, acc.ID, "http://private-proxy"); err == nil {
		t.Fatal("expired session survived")
	}
	if got := events[len(events)-1]; got.Action != "lookup" || got.Outcome != "missing" {
		t.Fatalf("missing read outcome: %+v", got)
	}
	empty, err := db.UpsertAccount(ctx, "empty-private-identity", "private-empty-buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if applied, err := db.ApplyCredentialRefresh(ctx, empty, "", nil, "expired"); err != nil || !applied {
		t.Fatal("empty expiration failed", err)
	}
	if got := events[len(events)-1]; got.Outcome != "unchanged" || got.Rows != 0 {
		t.Fatalf("zero-row expiration reported as deletion: %+v", got)
	}
	if err := db.DeleteAccount(ctx, empty.ID); err != nil {
		t.Fatal(err)
	}
	if got := events[len(events)-1]; got.Outcome != "unchanged" || got.Rows != 0 {
		t.Fatalf("zero-row cascade reported as deletion: %+v", got)
	}
	cascade, err := db.UpsertAccount(ctx, "cascade-private-identity", "private-cascade-buffer", nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutSession(ctx, cascade.ID, nil, map[string]any{"private-session": "private-key"}, expiry, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteAccount(ctx, cascade.ID); err != nil {
		t.Fatal(err)
	}
	if got := events[len(events)-1]; got.Reason != "account_delete" || got.Outcome != "committed" || got.Rows != 1 {
		t.Fatalf("cascade count missing: %+v", got)
	}
	raw, err := json.Marshal(events)
	if err != nil || strings.Contains(string(raw), "private-") {
		t.Fatal("session audit exposed authorization or route material")
	}
}
