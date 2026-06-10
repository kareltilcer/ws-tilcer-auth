// Package oauth contains the Google OAuth helpers: signed state encoding for the
// "site + return URL" round-trip and ID-token verification.
package oauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// StatePayload is what's encoded in the OAuth state param.
type StatePayload struct {
	Site     string `json:"site"`
	Redirect string `json:"redirect,omitempty"`
	Nonce    string `json:"nonce"`
	Exp      int64  `json:"exp"`
}

// SignState HMACs + base64url-encodes the payload. Returns (state, nonce, error).
// The caller must store the returned nonce in a short-lived cookie and verify it
// against StatePayload.Nonce on callback to make the state single-use.
func SignState(secret []byte, site, redirect string, ttl time.Duration) (string, string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	nonceStr := base64.RawURLEncoding.EncodeToString(nonce)
	p := StatePayload{
		Site:     site,
		Redirect: redirect,
		Nonce:    nonceStr,
		Exp:      time.Now().Add(ttl).Unix(),
	}
	body, err := json.Marshal(p)
	if err != nil {
		return "", "", err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(sig), nonceStr, nil
}

// VerifyState validates signature + expiry and returns the payload.
func VerifyState(secret []byte, raw string) (*StatePayload, error) {
	const sep = "."
	i := -1
	for k, c := range raw {
		if string(c) == sep {
			i = k
			break
		}
	}
	if i < 0 || i == len(raw)-1 {
		return nil, errors.New("malformed state")
	}
	bodyEnc, sigEnc := raw[:i], raw[i+1:]
	body, err := base64.RawURLEncoding.DecodeString(bodyEnc)
	if err != nil {
		return nil, fmt.Errorf("state body b64: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigEnc)
	if err != nil {
		return nil, fmt.Errorf("state sig b64: %w", err)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, errors.New("state signature invalid")
	}
	var p StatePayload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, fmt.Errorf("state json: %w", err)
	}
	if time.Now().Unix() > p.Exp {
		return nil, errors.New("state expired")
	}
	return &p, nil
}
