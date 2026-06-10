// Package jwt mints and verifies the site-scoped HS256 access tokens described in
// PRD §6. Claims are intentionally narrow so consuming backends do not need to
// understand the auth-service data model — just `aud`, `site`, `roles`, and `type`.
package jwt

import (
	"errors"
	"fmt"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	"github.com/tilcer/auth/backend/internal/ids"
)

// UserType mirrors users.type in the schema and the PRD §3.1 enum.
type UserType string

const (
	TypeSuperuser  UserType = "superuser"
	TypeMultiSite  UserType = "multi_site"
	TypeSingleSite UserType = "single_site"
)

// Claims is the wire shape of a site-scoped access token. The JSON tags match
// the PRD §6 example verbatim.
type Claims struct {
	Site  string   `json:"site"`
	Type  UserType `json:"type"`
	Roles []string `json:"roles"`
	Email string   `json:"email"`
	Name  string   `json:"name,omitempty"`
	jwtv5.RegisteredClaims
}

// Signer mints and verifies tokens with a single HS256 secret. Issuer + access TTL
// are fixed at construction so callers can't accidentally vary them per request.
type Signer struct {
	secret    []byte
	issuer    string
	accessTTL time.Duration
}

// New returns a Signer.
func New(secret []byte, issuer string, accessTTL time.Duration) *Signer {
	return &Signer{secret: secret, issuer: issuer, accessTTL: accessTTL}
}

// MintInput is the per-request data needed to build a token.
type MintInput struct {
	UserID      string
	Email       string
	DisplayName string
	Type        UserType
	SiteKey     string
	Roles       []string
}

// Mint returns the encoded JWT string and its expiry time.
func (s *Signer) Mint(in MintInput) (string, time.Time, error) {
	if in.UserID == "" || in.SiteKey == "" || in.Type == "" {
		return "", time.Time{}, errors.New("jwt mint: missing required input")
	}
	now := time.Now().UTC()
	exp := now.Add(s.accessTTL)
	c := Claims{
		Site:  in.SiteKey,
		Type:  in.Type,
		Roles: in.Roles,
		Email: in.Email,
		Name:  in.DisplayName,
		RegisteredClaims: jwtv5.RegisteredClaims{
			Issuer:    s.issuer,
			Subject:   in.UserID,
			Audience:  jwtv5.ClaimStrings{in.SiteKey},
			IssuedAt:  jwtv5.NewNumericDate(now),
			ExpiresAt: jwtv5.NewNumericDate(exp),
			ID:        ids.New(),
		},
	}
	tok := jwtv5.NewWithClaims(jwtv5.SigningMethodHS256, c)
	signed, err := tok.SignedString(s.secret)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign: %w", err)
	}
	return signed, exp, nil
}

// Verify parses raw, checks HS256 + issuer + expiry (required) and returns claims.
// It does NOT enforce audience — use VerifyForSite when the caller knows which
// site the token must be bound to. Verify is appropriate for the auth service's
// own endpoints (e.g. /me, /admin/*) where the site is read from the claim
// after verification.
func (s *Signer) Verify(raw string) (*Claims, error) {
	return s.verify(raw, "")
}

// VerifyForSite parses raw and enforces aud == expectedSite in addition to the
// usual checks. Use this from per-site consumers (e.g. /introspect for a specific
// site backend) so a token minted for site A cannot be replayed against site B.
func (s *Signer) VerifyForSite(raw, expectedSite string) (*Claims, error) {
	if expectedSite == "" {
		return nil, errors.New("expected site required")
	}
	return s.verify(raw, expectedSite)
}

func (s *Signer) verify(raw, expectedAud string) (*Claims, error) {
	c := &Claims{}
	opts := []jwtv5.ParserOption{
		jwtv5.WithIssuer(s.issuer),
		jwtv5.WithValidMethods([]string{jwtv5.SigningMethodHS256.Alg()}),
		jwtv5.WithExpirationRequired(),
	}
	if expectedAud != "" {
		opts = append(opts, jwtv5.WithAudience(expectedAud))
	}
	tok, err := jwtv5.ParseWithClaims(raw, c, func(t *jwtv5.Token) (any, error) {
		if t.Method.Alg() != jwtv5.SigningMethodHS256.Alg() {
			return nil, fmt.Errorf("unexpected alg %q", t.Method.Alg())
		}
		return s.secret, nil
	}, opts...)
	if err != nil {
		return nil, err
	}
	if !tok.Valid {
		return nil, errors.New("invalid token")
	}
	if c.Site == "" {
		return nil, errors.New("missing site claim")
	}
	if expectedAud != "" && c.Site != expectedAud {
		return nil, errors.New("site claim mismatch")
	}
	return c, nil
}

// AccessTTL returns the TTL passed to New, useful for setting `expires_in` in
// TokenResponse payloads.
func (s *Signer) AccessTTL() time.Duration { return s.accessTTL }
