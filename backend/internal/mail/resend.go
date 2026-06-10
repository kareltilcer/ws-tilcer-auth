package mail

import (
	"context"
	"errors"

	"github.com/resend/resend-go/v2"
)

// ResendMailer sends transactional email via Resend.
type ResendMailer struct {
	APIKey string
	From   string
}

// Send implements Mailer for ResendMailer.
func (r *ResendMailer) Send(_ context.Context, m Message) error {
	if r.APIKey == "" {
		return errors.New("resend: missing api key")
	}
	client := resend.NewClient(r.APIKey)
	params := &resend.SendEmailRequest{
		From:    r.From,
		To:      []string{m.To},
		Subject: m.Subject,
		Text:    m.Text,
	}
	if m.HTML != "" {
		params.Html = m.HTML
	}
	_, err := client.Emails.Send(params)
	return err
}
