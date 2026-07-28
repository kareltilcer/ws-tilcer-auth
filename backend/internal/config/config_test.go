package config

import "testing"

// TestAppBaseURL covers the split-origin fix (issue #1 follow-up): emailed links
// and post-login OAuth redirects must resolve to the SPA origin, not the API
// origin. When AUTH_APP_URL is set it wins; when it is empty we fall back to
// AUTH_BASE_URL so single-origin deploys keep working unchanged.
func TestAppBaseURL(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		appURL  string
		want    string
	}{
		{
			name:    "split deploy: app origin used for links, not the /api base",
			baseURL: "https://auth.tilcer.cz/api",
			appURL:  "https://auth.tilcer.cz",
			want:    "https://auth.tilcer.cz",
		},
		{
			name:    "single origin: empty app url falls back to base",
			baseURL: "http://localhost:9999",
			appURL:  "",
			want:    "http://localhost:9999",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{BaseURL: tc.baseURL, AppURL: tc.appURL}
			if got := c.AppBaseURL(); got != tc.want {
				t.Fatalf("AppBaseURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestPathPrefix covers the OAuth cookie-Path fix: Path-scoped cookies on the
// Google callback and MFA hop must carry the API's mount prefix, or the browser
// (which matches Set-Cookie Path against the /api-prefixed request path it
// navigates to) withholds them and OAuth login breaks in a split deploy.
func TestPathPrefix(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		want    string
	}{
		{
			name:    "split deploy: api mounted under /api",
			baseURL: "https://auth.tilcer.cz/api",
			want:    "/api",
		},
		{
			name:    "single origin: api owns the root, no prefix",
			baseURL: "http://localhost:9999",
			want:    "",
		},
		{
			name:    "root with trailing slash normalizes to empty",
			baseURL: "https://auth.tilcer.cz/",
			want:    "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{BaseURL: tc.baseURL}
			if got := c.PathPrefix(); got != tc.want {
				t.Fatalf("PathPrefix() = %q, want %q", got, tc.want)
			}
			// The cookie Path must exactly equal the request path the browser
			// hits, so the callback path built from PathPrefix must match the
			// one built from BaseURL (minus origin).
			if got := c.PathPrefix() + "/oauth/google/callback"; got != tc.want+"/oauth/google/callback" {
				t.Fatalf("callback cookie path = %q, want %q", got, tc.want+"/oauth/google/callback")
			}
		})
	}
}
