package log

import (
	"context"
	"log/slog"
	"os"
)

type ctxKey string

const (
	requestIDKey ctxKey = "request_id"
	userIDKey    ctxKey = "user_id"
)

// New returns a JSON slog.Logger writing to stdout.
func New() *slog.Logger {
	h := slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	return slog.New(h)
}

// WithRequestID stores a request id on ctx for downstream logging.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, requestIDKey, id)
}

// RequestID reads the stored request id, "" if absent.
func RequestID(ctx context.Context) string {
	v, _ := ctx.Value(requestIDKey).(string)
	return v
}

// WithUserID tags ctx with an authenticated user id (after auth middleware resolves).
func WithUserID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, userIDKey, id)
}

// UserID reads the stored user id, "" if absent.
func UserID(ctx context.Context) string {
	v, _ := ctx.Value(userIDKey).(string)
	return v
}

// FromCtx returns a logger preloaded with request_id + user_id (when present).
func FromCtx(ctx context.Context, base *slog.Logger) *slog.Logger {
	l := base
	if rid := RequestID(ctx); rid != "" {
		l = l.With(slog.String("request_id", rid))
	}
	if uid := UserID(ctx); uid != "" {
		l = l.With(slog.String("user_id", uid))
	}
	return l
}
