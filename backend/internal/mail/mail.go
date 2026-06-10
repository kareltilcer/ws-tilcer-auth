// Package mail provides a thin Mailer interface with three implementations:
// Resend (preferred), SMTP fallback, and a log-only stub used when no provider is
// configured (development). The PRD only mandates Resend + SMTP fallback; the stub
// keeps the dev story usable without any external setup.
package mail

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/smtp"
	"strings"
)

// Mailer sends transactional emails (verification, password reset, invites).
type Mailer interface {
	Send(ctx context.Context, m Message) error
}

// Message is the simple {to, subject, text/html} envelope we use.
type Message struct {
	To      string
	Subject string
	Text    string
	HTML    string // optional; falls back to Text when empty
}

// LogMailer logs messages instead of sending them — useful in dev/tests.
type LogMailer struct {
	From   string
	Logger *slog.Logger
}

// Send implements Mailer for LogMailer.
func (l *LogMailer) Send(_ context.Context, m Message) error {
	l.Logger.Info("mail.send (log-only)",
		slog.String("from", l.From),
		slog.String("to", m.To),
		slog.String("subject", m.Subject),
		slog.String("text", m.Text),
	)
	return nil
}

// SMTPMailer sends via plain SMTP (PLAIN auth). Used as fallback when Resend is
// not configured.
type SMTPMailer struct {
	Host string
	Port int
	User string
	Pass string
	From string
}

// Send implements Mailer for SMTPMailer.
func (s *SMTPMailer) Send(_ context.Context, m Message) error {
	if s.Host == "" || s.Port == 0 || s.From == "" {
		return errors.New("smtp: missing host/port/from")
	}
	auth := smtp.PlainAuth("", s.User, s.Pass, s.Host)
	addr := fmt.Sprintf("%s:%d", s.Host, s.Port)
	body := buildRFC822(s.From, m)
	return smtp.SendMail(addr, auth, s.From, []string{m.To}, []byte(body))
}

func buildRFC822(from string, m Message) string {
	var b strings.Builder
	b.WriteString("From: ")
	b.WriteString(from)
	b.WriteString("\r\nTo: ")
	b.WriteString(m.To)
	b.WriteString("\r\nSubject: ")
	b.WriteString(m.Subject)
	b.WriteString("\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	b.WriteString(m.Text)
	return b.String()
}
