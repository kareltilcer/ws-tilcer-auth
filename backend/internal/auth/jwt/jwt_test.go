package jwt_test

import (
	"strings"
	"testing"
	"time"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
)

func TestMintVerify_RoundTrip(t *testing.T) {
	s := authjwt.New([]byte("dev-only-secret-32-bytes-padding!!!"), "auth.tilcer.cz", 15*time.Minute)
	tok, exp, err := s.Mint(authjwt.MintInput{
		UserID: "u1", Email: "a@b.c", DisplayName: "A",
		Type: authjwt.TypeMultiSite, SiteKey: "blog", Roles: []string{"editor"},
	})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if strings.Count(tok, ".") != 2 {
		t.Fatalf("token shape: %s", tok)
	}
	if exp.Before(time.Now()) {
		t.Fatalf("exp in past: %v", exp)
	}

	c, err := s.Verify(tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if c.Site != "blog" || c.Type != authjwt.TypeMultiSite || c.Email != "a@b.c" {
		t.Fatalf("bad claims: %+v", c)
	}
	if len(c.Audience) != 1 || c.Audience[0] != "blog" {
		t.Fatalf("bad aud: %v", c.Audience)
	}
	if len(c.Roles) != 1 || c.Roles[0] != "editor" {
		t.Fatalf("bad roles: %v", c.Roles)
	}
}

func TestVerify_RejectsWrongSecret(t *testing.T) {
	a := authjwt.New([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "auth", time.Minute)
	b := authjwt.New([]byte("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"), "auth", time.Minute)
	tok, _, _ := a.Mint(authjwt.MintInput{UserID: "u", SiteKey: "blog", Type: authjwt.TypeSingleSite})
	if _, err := b.Verify(tok); err == nil {
		t.Fatal("want verify failure on wrong secret")
	}
}

func TestVerify_RejectsExpired(t *testing.T) {
	s := authjwt.New([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "auth", -time.Second)
	tok, _, _ := s.Mint(authjwt.MintInput{UserID: "u", SiteKey: "blog", Type: authjwt.TypeSingleSite})
	if _, err := s.Verify(tok); err == nil {
		t.Fatal("want expired error")
	}
}
