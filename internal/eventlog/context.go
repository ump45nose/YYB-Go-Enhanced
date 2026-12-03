package eventlog

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
)

type operationKey struct{}
type operationTrace struct{ id, runDigest string }

var safeTraceID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// WithOperation creates a local correlation ID. A client run ID is metadata,
// never an authorization input. Persist only a domain-separated SHA-256 digest
// of untrusted run metadata; the raw header is never written to the log.
func WithOperation(ctx context.Context, runID string) context.Context {
	if !safeTraceID.MatchString(runID) {
		runID = ""
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ctx // Missing evidence must not change an authentication decision.
	}
	raw[6], raw[8] = raw[6]&0x0f|0x40, raw[8]&0x3f|0x80
	h := hex.EncodeToString(raw[:])
	id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	digest := ""
	if runID != "" {
		sum := sha256.Sum256([]byte("benefits-wechat-run-v1\x00" + runID))
		digest = hex.EncodeToString(sum[:])
	}
	return context.WithValue(ctx, operationKey{}, operationTrace{id, digest})
}

func EnsureOperation(ctx context.Context) context.Context {
	if _, ok := ctx.Value(operationKey{}).(operationTrace); ok {
		return ctx
	}
	return WithOperation(ctx, "")
}

func (f Fields) WithContext(ctx context.Context) Fields {
	if trace, ok := ctx.Value(operationKey{}).(operationTrace); ok {
		f.operationID, f.runDigest = trace.id, trace.runDigest
	}
	return f
}
