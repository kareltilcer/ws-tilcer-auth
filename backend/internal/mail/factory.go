package mail

import (
	"errors"
	"log/slog"

	"github.com/tilcer/auth/backend/internal/config"
)

// ErrNoMailer is returned by FromConfig when neither Resend nor SMTP is set and
// the deployment is not in dev mode (AUTH_DEV_SEED=true). Falling back to
// LogMailer silently in prod would write reset/verification tokens to stdout —
// PRD §8 forbids storing email tokens in plaintext anywhere they outlive the
// request.
var ErrNoMailer = errors.New("mail: no provider configured (set RESEND_API_KEY or SMTP_HOST; LogMailer is gated behind AUTH_DEV_SEED=true)")

// FromConfig picks the right Mailer at startup. Priority: Resend > SMTP >
// LogMailer (dev only). Returns ErrNoMailer when nothing is configured in a
// non-dev environment so the misconfiguration is caught at boot, not later
// when a user requests a password reset.
func FromConfig(cfg *config.Config, logger *slog.Logger) (Mailer, error) {
	if cfg.ResendAPIKey != "" {
		return &ResendMailer{APIKey: cfg.ResendAPIKey, From: cfg.MailFrom}, nil
	}
	if cfg.SMTPHost != "" && cfg.SMTPPort != 0 {
		return &SMTPMailer{Host: cfg.SMTPHost, Port: cfg.SMTPPort, User: cfg.SMTPUser, Pass: cfg.SMTPPass, From: pick(cfg.SMTPFrom, cfg.MailFrom)}, nil
	}
	if !cfg.DevSeed {
		return nil, ErrNoMailer
	}
	logger.Warn("mail: using LogMailer; dev only — tokens will be written to stdout")
	return &LogMailer{From: cfg.MailFrom, Logger: logger}, nil
}

func pick(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
