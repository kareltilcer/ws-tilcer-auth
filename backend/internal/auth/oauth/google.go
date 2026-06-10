package oauth

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/oauth2"
	googleOAuth "golang.org/x/oauth2/google"
	"google.golang.org/api/idtoken"
)

// GoogleClient holds the per-process Google OAuth config.
type GoogleClient struct {
	cfg *oauth2.Config
}

// NewGoogleClient builds a Google OAuth client from env (id, secret, redirect URI).
func NewGoogleClient(clientID, clientSecret, redirectURL string) *GoogleClient {
	return &GoogleClient{
		cfg: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"openid", "email", "profile"},
			Endpoint:     googleOAuth.Endpoint,
		},
	}
}

// ConsentURL builds the redirect target for /oauth/google/start.
func (g *GoogleClient) ConsentURL(state string) string {
	return g.cfg.AuthCodeURL(state, oauth2.AccessTypeOnline)
}

// IDInfo is the slice of an ID token claims we care about.
type IDInfo struct {
	Sub           string
	Email         string
	EmailVerified bool
	Name          string
}

// Exchange swaps an auth code for tokens and returns the verified ID token claims.
func (g *GoogleClient) Exchange(ctx context.Context, code string) (*IDInfo, error) {
	if code == "" {
		return nil, errors.New("missing code")
	}
	tok, err := g.cfg.Exchange(ctx, code)
	if err != nil {
		return nil, err
	}
	idToken, _ := tok.Extra("id_token").(string)
	if idToken == "" {
		return nil, errors.New("no id_token in response")
	}
	payload, err := idtoken.Validate(ctx, idToken, g.cfg.ClientID)
	if err != nil {
		return nil, err
	}
	out := &IDInfo{
		Sub:   payload.Subject,
		Email: strings.ToLower(toString(payload.Claims["email"])),
		Name:  toString(payload.Claims["name"]),
	}
	if v, ok := payload.Claims["email_verified"].(bool); ok {
		out.EmailVerified = v
	}
	return out, nil
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
