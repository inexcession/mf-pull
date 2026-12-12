package mfclient

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"mf-pull/internal/clock"
	"mf-pull/internal/redact"
	"mf-pull/internal/state"
	"mf-pull/internal/totp"
)

type stubSecretStore struct {
	email      string
	password   string
	totpSeed   string
	emailErr   error
	passErr    error
	seedErr    error
	emailCalls atomic.Int32
	passCalls  atomic.Int32
	totpCalls  atomic.Int32
}

func (s *stubSecretStore) Email(_ context.Context) (string, error) {
	s.emailCalls.Add(1)
	if s.emailErr != nil {
		return "", s.emailErr
	}
	return s.email, nil
}

func (s *stubSecretStore) Password(_ context.Context) (string, error) {
	s.passCalls.Add(1)
	if s.passErr != nil {
		return "", s.passErr
	}
	return s.password, nil
}

func (s *stubSecretStore) TOTPSeed(_ context.Context) (string, error) {
	s.totpCalls.Add(1)
	if s.seedErr != nil {
		return "", s.seedErr
	}
	return s.totpSeed, nil
}

func newTestTLSClient(servers ...*httptest.Server) *http.Client {
	pool := x509.NewCertPool()
	for _, srv := range servers {
		if srv.Certificate() != nil {
			pool.AddCert(srv.Certificate())
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig.RootCAs = pool
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
	}
}

func TestCheckSession(t *testing.T) {
	t.Run("valid authenticated page", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/accounts" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="meta-tok-1"></head><body data-mf-authenticated="true"><div id="accounts_summary">OK</div></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		if err := c.CheckSession(t.Context()); err != nil {
			t.Fatalf("CheckSession() error = %v, want nil", err)
		}
		if got := c.getCSRFToken(); got != "meta-tok-1" {
			t.Fatalf("csrfToken = %q, want %q", got, "meta-tok-1")
		}
	})

	t.Run("benign redirect followed to authenticated page", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/accounts":
				http.Redirect(w, r, "/accounts/summary", http.StatusFound)
			case "/accounts/summary":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body><a href="/accounts/refresh_all">Refresh</a><a href="/sign_out">Logout</a></body></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		if err := c.CheckSession(t.Context()); err != nil {
			t.Fatalf("CheckSession() error = %v, want nil", err)
		}
	})

	t.Run("authenticated page mentioning 2fa and authenticator settings succeeds", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/accounts" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><a href="/accounts/refresh_all">Refresh</a><a href="/settings/two_factor">2FA Authenticator</a><input aria-invalid="false"></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		if err := c.CheckSession(t.Context()); err != nil {
			t.Fatalf("CheckSession() error = %v, want nil", err)
		}
	})

	t.Run("authenticated page with faggregation_queue2 link succeeds", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/accounts" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><a class="btn btn-warning" data-remote="true" rel="nofollow" data-method="post" href="/faggregation_queue2">一括更新</a></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		if err := c.CheckSession(t.Context()); err != nil {
			t.Fatalf("CheckSession() error = %v, want nil", err)
		}
	})

	t.Run("302 redirect to sign_in", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/sign_in", http.StatusFound)
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		err = c.CheckSession(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("CheckSession() error = %v, want %v", err, ErrSessionExpired)
		}
	})

	t.Run("302 redirect to separate IDBaseURL", func(t *testing.T) {
		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			t.Fatal("ID server should not be hit during CheckSession redirect stop")
		}))
		defer idSrv.Close()

		appSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, idSrv.URL+"/oauth/authorize", http.StatusFound)
		}))
		defer appSrv.Close()

		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:   appSrv.URL,
				IDBaseURL: idSrv.URL,
			},
			HTTPClient: newTestTLSClient(appSrv, idSrv),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		err = c.CheckSession(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("CheckSession() error = %v, want %v", err, ErrSessionExpired)
		}
	})

	t.Run("HTTP 200 sign-in page", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html data-mf-page="sign_in"><form action="/sign_in/password"><input type="password" name="password"></form></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		err = c.CheckSession(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("CheckSession() error = %v, want %v", err, ErrSessionExpired)
		}
	})

	t.Run("interactive challenge", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body data-mf-challenge="true">Please verify you are human (hcaptcha)</body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		err = c.CheckSession(t.Context())
		if !errors.Is(err, ErrInteractiveChallenge) {
			t.Fatalf("CheckSession() error = %v, want %v", err, ErrInteractiveChallenge)
		}
	})

	t.Run("502 Bad Gateway mentioning CAPTCHA returns service error", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1><p>If this persists, contact support (no CAPTCHA needed).</p></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		err = c.CheckSession(t.Context())
		if err == nil {
			t.Fatal("CheckSession() error = nil, want non-nil service error")
		}
		if errors.Is(err, ErrInteractiveChallenge) {
			t.Fatalf("CheckSession() error = %v, should not be ErrInteractiveChallenge", err)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("CheckSession() error = %v, should not be ErrSessionExpired", err)
		}
		if !strings.Contains(err.Error(), "502") {
			t.Fatalf("CheckSession() error = %v, want status 502", err)
		}
	})

	t.Run("429 Too Many Requests returns service error", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`<html><head><title>429 Too Many Requests</title></head><body>Rate limit exceeded; please retry login later.</body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		err = c.CheckSession(t.Context())
		if err == nil {
			t.Fatal("CheckSession() error = nil, want non-nil service error")
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("CheckSession() error = %v, should not be ErrSessionExpired", err)
		}
		if errors.Is(err, ErrInteractiveChallenge) {
			t.Fatalf("CheckSession() error = %v, should not be ErrInteractiveChallenge", err)
		}
		if !strings.Contains(err.Error(), "429") {
			t.Fatalf("CheckSession() error = %v, want status 429", err)
		}
	})

	t.Run("302 redirect to off-origin authenticated page is rejected", func(t *testing.T) {
		var offOriginHits atomic.Int32
		offOriginSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			offOriginHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body data-mf-authenticated="true">Spoofed</body></html>`))
		}))
		defer offOriginSrv.Close()

		appSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, offOriginSrv.URL+"/accounts", http.StatusFound)
		}))
		defer appSrv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: appSrv.URL},
			HTTPClient: newTestTLSClient(appSrv, offOriginSrv),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		err = c.CheckSession(t.Context())
		if !errors.Is(err, errDisallowedOrigin) {
			t.Fatalf("CheckSession() error = %v, want %v", err, errDisallowedOrigin)
		}
		if offOriginHits.Load() != 0 {
			t.Fatalf("off-origin server received %d requests, want 0", offOriginHits.Load())
		}
	})

	t.Run("302 redirect to off-origin sign_in is rejected", func(t *testing.T) {
		var offOriginHits atomic.Int32
		offOriginSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			offOriginHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer offOriginSrv.Close()

		appSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, offOriginSrv.URL+"/sign_in", http.StatusFound)
		}))
		defer appSrv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: appSrv.URL},
			HTTPClient: newTestTLSClient(appSrv, offOriginSrv),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		err = c.CheckSession(t.Context())
		if !errors.Is(err, errDisallowedOrigin) {
			t.Fatalf("CheckSession() error = %v, want %v", err, errDisallowedOrigin)
		}
		if offOriginHits.Load() != 0 {
			t.Fatalf("off-origin server received %d requests, want 0", offOriginHits.Load())
		}
	})

	t.Run("HTTP 200 authenticated response from non-BaseURL finalURL is rejected", func(t *testing.T) {
		cases := []struct {
			name     string
			finalURL string
		}{
			{
				name:     "off-origin final URL",
				finalURL: "https://evil.example/accounts",
			},
			{
				name:     "IDBaseURL final URL distinct from BaseURL",
				finalURL: "https://id.example.test/accounts",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				spoofedURL, parseErr := url.Parse(tc.finalURL)
				if parseErr != nil {
					t.Fatalf("url.Parse(%q) error = %v", tc.finalURL, parseErr)
				}

				c, err := New(Config{
					Endpoints: Endpoints{
						BaseURL:   "https://app.example.test",
						IDBaseURL: "https://id.example.test",
					},
					HTTPClient: &http.Client{
						Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
							spoofReq := req.Clone(req.Context())
							spoofReq.URL = spoofedURL
							return &http.Response{
								StatusCode: http.StatusOK,
								Body:       ioNopCloser(`<html><head><meta name="csrf-token" content="spoofed-csrf"></head><body data-mf-authenticated="true">OK</body></html>`),
								Header:     make(http.Header),
								Request:    spoofReq,
							}, nil
						}),
					},
				})
				if err != nil {
					t.Fatalf("New() error = %v", err)
				}
				c.setCSRFToken("original-csrf")

				err = c.CheckSession(t.Context())
				if !errors.Is(err, errDisallowedOrigin) {
					t.Fatalf("CheckSession() error = %v, want %v", err, errDisallowedOrigin)
				}
				if tc.name == "off-origin final URL" && c.getCSRFToken() != "original-csrf" {
					t.Fatalf("csrfToken = %q, want %q", c.getCSRFToken(), "original-csrf")
				}
			})
		}
	})
}

func TestSignIn_FullFlowWithTOTPAndCookieRotation(t *testing.T) {
	fixedNow := time.Now().UTC().Truncate(time.Second)
	clk := clock.NewFixed(fixedNow)
	seed := "JBSWY3DPEHPK3PXP"
	expectedTOTP, err := totp.Generate(seed, fixedNow)
	if err != nil {
		t.Fatalf("totp.Generate() error = %v", err)
	}

	const (
		userEmail    = "alice@example.com"
		userPassword = "super-secret-password-99"
	)

	var appSrv *httptest.Server

	idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
			http.SetCookie(w, &http.Cookie{
				Name:     "pre_auth",
				Value:    "pre-auth-cookie-val",
				Path:     "/",
				HttpOnly: true,
				Secure:   true,
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`
				<html>
				<head><meta content="csrf-step-1" name="csrf-token"></head>
				<body data-mf-page="sign_in">
					<form action="/sign_in/password" method="post">
						<input type="hidden" name="authenticity_token" value="form-csrf-1">
						<input type="email" name="mfid_user[email]">
						<input type="password" name="mfid_user[password]">
					</form>
				</body>
				</html>
			`))

		case r.Method == http.MethodPost && r.URL.Path == "/sign_in/password":
			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("ParseForm error = %v", parseErr)
			}
			if got := r.FormValue("authenticity_token"); got != "form-csrf-1" {
				t.Fatalf("password csrf = %q, want %q", got, "form-csrf-1")
			}
			if got := r.FormValue("mfid_user[email]"); got != userEmail {
				t.Fatalf("email = %q, want %q", got, userEmail)
			}
			if got := r.FormValue("mfid_user[password]"); got != userPassword {
				t.Fatalf("password mismatch")
			}

			http.SetCookie(w, &http.Cookie{
				Name:   "pre_auth",
				Value:  "",
				Path:   "/",
				MaxAge: -1,
			})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`
				<html>
				<body data-mf-page="totp">
					<form action="/sign_in/totp" method="post">
						<input type="hidden" name="authenticity_token" value="form-csrf-2">
						<input type="text" name="otp_attempt">
					</form>
				</body>
				</html>
			`))

		case r.Method == http.MethodPost && r.URL.Path == "/sign_in/totp":
			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("ParseForm error = %v", parseErr)
			}
			if got := r.FormValue("authenticity_token"); got != "form-csrf-2" {
				t.Fatalf("totp csrf = %q, want %q", got, "form-csrf-2")
			}
			if got := r.FormValue("otp_attempt"); got != expectedTOTP {
				t.Fatalf("otp_attempt = %q, want %q", got, expectedTOTP)
			}
			http.Redirect(w, r, appSrv.URL+"/auth/callback", http.StatusFound)

		default:
			http.NotFound(w, r)
		}
	}))
	defer idSrv.Close()

	appSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/callback":
			http.SetCookie(w, &http.Cookie{
				Name:     "_mf_session",
				Value:    "session-secret-v2",
				Path:     "/",
				Expires:  fixedNow.Add(24 * time.Hour),
				HttpOnly: true,
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
			})
			http.Redirect(w, r, "/accounts", http.StatusFound)

		case "/accounts":
			sessCookie, cookieErr := r.Cookie("_mf_session")
			if cookieErr != nil || (sessCookie.Value != "session-secret-v2" && sessCookie.Value != "session-secret-v3-rotated") {
				http.Redirect(w, r, "/sign_in", http.StatusFound)
				return
			}
			if sessCookie.Value == "session-secret-v2" {
				http.SetCookie(w, &http.Cookie{
					Name:     "_mf_session",
					Value:    "session-secret-v3-rotated",
					Path:     "/",
					Expires:  fixedNow.Add(48 * time.Hour),
					HttpOnly: true,
					Secure:   true,
					SameSite: http.SameSiteLaxMode,
				})
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="app-csrf-token"></head><body data-mf-authenticated="true"><a href="/accounts/refresh_all">Refresh</a></body></html>`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer appSrv.Close()

	scrubber := redact.NewScrubber()
	creds := &stubSecretStore{
		email:    userEmail,
		password: userPassword,
		totpSeed: seed,
	}

	c, err := New(Config{
		Endpoints: Endpoints{
			BaseURL:   appSrv.URL,
			IDBaseURL: idSrv.URL,
		},
		HTTPClient: newTestTLSClient(appSrv, idSrv),
		Clock:      clk,
		Scrubber:   scrubber,
		InitialCookies: []state.StoredCookie{
			{
				Name:    "expired_cookie",
				Value:   "old-expired-val",
				Path:    "/",
				Expires: fixedNow.Add(-1 * time.Hour),
			},
			{
				Name:     "_mf_session",
				Value:    "session-secret-v1-stale",
				Path:     "/",
				Expires:  fixedNow.Add(1 * time.Hour),
				HttpOnly: true,
				Secure:   true,
			},
		},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if err := c.SignIn(t.Context(), creds); err != nil {
		t.Fatalf("SignIn() error = %v", err)
	}

	if creds.totpCalls.Load() != 1 {
		t.Fatalf("TOTPSeed calls = %d, want 1", creds.totpCalls.Load())
	}

	exported := c.ExportCookies()
	if len(exported) != 1 {
		t.Fatalf("ExportCookies() len = %d, want 1 (%+v)", len(exported), exported)
	}
	gotCookie := exported[0]
	if gotCookie.Name != "_mf_session" ||
		gotCookie.Value != "session-secret-v3-rotated" ||
		!gotCookie.HttpOnly ||
		!gotCookie.Secure ||
		gotCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("exported cookie = %+v, unexpected metadata", gotCookie)
	}

	// Verify all sensitive values were registered in scrubber.
	leakText := fmt.Sprintf("email=%s pw=%s seed=%s otp=%s c1=%s c2=%s",
		userEmail, userPassword, seed, expectedTOTP, "session-secret-v1-stale", "session-secret-v3-rotated")
	scrubbed := scrubber.Scrub(leakText)
	for _, secret := range []string{userEmail, userPassword, seed, expectedTOTP, "session-secret-v1-stale", "session-secret-v3-rotated"} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("scrubber failed to redact %q: %s", secret, scrubbed)
		}
	}
}

func TestSignIn_StageSpecificFormAndFieldSelection(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 15, 0, time.UTC)
	clk := clock.NewFixed(fixedNow)
	seed := "JBSWY3DPEHPK3PXP"
	expectedTOTP, err := totp.Generate(seed, fixedNow)
	if err != nil {
		t.Fatalf("totp.Generate() error = %v", err)
	}

	const (
		userEmail    = "alice@example.com"
		userPassword = "super-secret-password-99"
	)

	var searchHits atomic.Int32
	var noticeHits atomic.Int32
	var passwordHits atomic.Int32
	var totpHits atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`
				<html>
				<body data-mf-page="sign_in">
					<header>
						<form action="/search" method="get">
							<input type="text" name="q">
							<input type="submit" value="Search">
						</form>
					</header>
					<form action="/notice/dismiss" method="post">
						<input type="hidden" name="authenticity_token" value="wrong-csrf-notice">
						<input type="text" name="feedback_note">
					</form>
					<form action="/sign_in/password" method="post">
						<input type="hidden" name="authenticity_token" value="form-csrf-pw">
						<input type="text" name="password_hint_note">
						<input type="email" name="mfid_user[email]">
						<input type="password" name="mfid_user[password]">
					</form>
				</body>
				</html>
			`))

		case r.URL.Path == "/search":
			searchHits.Add(1)
			http.NotFound(w, r)

		case r.URL.Path == "/notice/dismiss":
			noticeHits.Add(1)
			http.NotFound(w, r)

		case r.Method == http.MethodPost && r.URL.Path == "/sign_in/password":
			passwordHits.Add(1)
			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("ParseForm error = %v", parseErr)
			}
			if got := r.FormValue("authenticity_token"); got != "form-csrf-pw" {
				t.Fatalf("password csrf = %q, want %q", got, "form-csrf-pw")
			}
			if got := r.FormValue("mfid_user[email]"); got != userEmail {
				t.Fatalf("email = %q, want %q", got, userEmail)
			}
			if got := r.FormValue("mfid_user[password]"); got != userPassword {
				t.Fatalf("password = %q, want %q", got, userPassword)
			}
			if got := r.FormValue("password_hint_note"); got != "" {
				t.Fatalf("unexpected password_hint_note = %q", got)
			}

			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`
				<html>
				<body data-mf-page="totp">
					<header>
						<form action="/search" method="get">
							<input type="text" name="q">
						</form>
					</header>
					<form action="/help/feedback" method="post">
						<input type="hidden" name="authenticity_token" value="wrong-csrf-totp">
						<input type="text" name="comment">
					</form>
					<form action="/sign_in/totp" method="post">
						<input type="hidden" name="authenticity_token" value="form-csrf-totp">
						<input type="text" name="device_note">
						<input type="text" name="otp_attempt">
					</form>
				</body>
				</html>
			`))

		case r.Method == http.MethodPost && r.URL.Path == "/sign_in/totp":
			totpHits.Add(1)
			if parseErr := r.ParseForm(); parseErr != nil {
				t.Fatalf("ParseForm error = %v", parseErr)
			}
			if got := r.FormValue("authenticity_token"); got != "form-csrf-totp" {
				t.Fatalf("totp csrf = %q, want %q", got, "form-csrf-totp")
			}
			if got := r.FormValue("otp_attempt"); got != expectedTOTP {
				t.Fatalf("otp_attempt = %q, want %q", got, expectedTOTP)
			}
			if got := r.FormValue("q"); got != "" {
				t.Fatalf("unexpected q = %q", got)
			}
			if got := r.FormValue("device_note"); got != "" {
				t.Fatalf("unexpected device_note = %q", got)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>Signed in</body></html>`))

		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body data-mf-authenticated="true">OK</body></html>`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := New(Config{
		Endpoints:  Endpoints{BaseURL: srv.URL},
		HTTPClient: srv.Client(),
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	creds := &stubSecretStore{
		email:    userEmail,
		password: userPassword,
		totpSeed: seed,
	}
	if err := c.SignIn(t.Context(), creds); err != nil {
		t.Fatalf("SignIn() error = %v", err)
	}
	if searchHits.Load() != 0 {
		t.Fatalf("/search hits = %d, want 0", searchHits.Load())
	}
	if noticeHits.Load() != 0 {
		t.Fatalf("/notice/dismiss hits = %d, want 0", noticeHits.Load())
	}
	if passwordHits.Load() != 1 || totpHits.Load() != 1 {
		t.Fatalf("hits password=%d totp=%d, want (1, 1)", passwordHits.Load(), totpHits.Load())
	}
}

func TestSignIn_RejectsSearchOnlyStagePages(t *testing.T) {
	t.Run("sign-in page with only search form does not read or submit credentials", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{
				name: "GET search form",
				body: `<html><body data-mf-page="sign_in"><form action="/search" method="get"><input type="text" name="q"></form></body></html>`,
			},
			{
				name: "POST search form",
				body: `<html><body data-mf-page="sign_in"><form action="/search" method="post"><input type="text" name="q"></form></body></html>`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var searchHits atomic.Int32
				var passwordHits atomic.Int32

				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(tc.body))
					case r.URL.Path == "/search":
						searchHits.Add(1)
						http.NotFound(w, r)
					case r.URL.Path == "/sign_in/password":
						passwordHits.Add(1)
						http.NotFound(w, r)
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
				if err != nil {
					t.Fatalf("New() error = %v", err)
				}

				creds := &stubSecretStore{
					email:    "alice@example.com",
					password: "super-secret-password",
					totpSeed: "JBSWY3DPEHPK3PXP",
				}
				signInErr := c.SignIn(t.Context(), creds)
				if signInErr == nil {
					t.Fatal("SignIn() succeeded, want error")
				}
				if searchHits.Load() != 0 {
					t.Fatalf("/search hits = %d, want 0", searchHits.Load())
				}
				if passwordHits.Load() != 0 {
					t.Fatalf("/sign_in/password hits = %d, want 0", passwordHits.Load())
				}
				if creds.emailCalls.Load() != 0 || creds.passCalls.Load() != 0 || creds.totpCalls.Load() != 0 {
					t.Fatalf("credentials accessed: email=%d pass=%d totp=%d, want (0, 0, 0)",
						creds.emailCalls.Load(), creds.passCalls.Load(), creds.totpCalls.Load())
				}
			})
		}
	})

	t.Run("totp page with only search form does not read or submit TOTP", func(t *testing.T) {
		var searchHits atomic.Int32
		var totpHits atomic.Int32

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<form action="/sign_in/password" method="post"><input type="email" name="email"><input type="password" name="password"></form>`))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/password":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body data-mf-page="totp"><form action="/search" method="get"><input type="text" name="q"></form></body></html>`))
			case r.URL.Path == "/search":
				searchHits.Add(1)
				http.NotFound(w, r)
			case r.URL.Path == "/sign_in/totp":
				totpHits.Add(1)
				http.NotFound(w, r)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{
			email:    "alice@example.com",
			password: "super-secret-password",
			totpSeed: "JBSWY3DPEHPK3PXP",
		}
		signInErr := c.SignIn(t.Context(), creds)
		if signInErr == nil {
			t.Fatal("SignIn() succeeded, want error")
		}
		if searchHits.Load() != 0 {
			t.Fatalf("/search hits = %d, want 0", searchHits.Load())
		}
		if totpHits.Load() != 0 {
			t.Fatalf("/sign_in/totp hits = %d, want 0", totpHits.Load())
		}
		if creds.totpCalls.Load() != 0 {
			t.Fatalf("totpCalls = %d, want 0", creds.totpCalls.Load())
		}
	})
}

func TestExtractForms_EdgeCases(t *testing.T) {
	t.Run("autocomplete one-time-code preferred over earlier generic text", func(t *testing.T) {
		body := `<form action="/verify" method="post">
			<input type="hidden" name="code" value="ignored-hidden">
			<input type="text" name="note">
			<input type="tel" name="challenge_digits" autocomplete="one-time-code">
		</form>`
		pf := extractTOTPForm(body)
		if pf.otpField != "challenge_digits" {
			t.Fatalf("otpField = %q, want challenge_digits", pf.otpField)
		}
	})

	t.Run("ignores non-data input types for email and password", func(t *testing.T) {
		body := `<form action="/login" method="post">
			<input type="hidden" name="email" value="stale@example.com">
			<input type="submit" name="password" value="Submit">
			<input type="text" name="password_hint">
			<input type="email" name="user_mail">
			<input type="password" name="user_secret">
		</form>`
		pf := extractPasswordForm(body)
		if pf.emailField != "user_mail" {
			t.Fatalf("emailField = %q, want user_mail", pf.emailField)
		}
		if pf.passwordField != "user_secret" {
			t.Fatalf("passwordField = %q, want user_secret", pf.passwordField)
		}
	})

	t.Run("fallback without form element uses document inputs and meta csrf", func(t *testing.T) {
		body := `<html><head><meta name="csrf-token" content="meta-tok"></head>
			<body><input type="email" name="login_email"><input type="password" name="login_pass"></body></html>`
		pf := extractPasswordForm(body)
		if pf.csrfToken != "meta-tok" || pf.emailField != "login_email" || pf.passwordField != "login_pass" {
			t.Fatalf("parsedForm = %+v, unexpected fallback result", pf)
		}
	})
}

func TestSignIn_Errors(t *testing.T) {
	t.Run("rejected password 401", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sign_in":
				_, _ = w.Write([]byte(`<form action="/sign_in/password"><input name="email"><input type="password" name="password"></form>`))
			case "/sign_in/password":
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`Invalid credentials`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		creds := &stubSecretStore{email: "user@example.com", password: "wrong-password", totpSeed: "JBSWY3DPEHPK3PXP"}
		err = c.SignIn(t.Context(), creds)
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("SignIn() error = %v, want %v", err, ErrInvalidCredentials)
		}
		if creds.totpCalls.Load() != 0 {
			t.Fatalf("TOTPSeed should not be called when password fails")
		}
	})

	t.Run("rejected password 200 sign-in page with error", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sign_in":
				_, _ = w.Write([]byte(`<form action="/sign_in/password"><input name="email"><input type="password" name="password"></form>`))
			case "/sign_in/password":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html data-mf-page="sign_in"><div data-mf-error="true">Invalid email or password</div><form action="/sign_in/password"><input type="password" name="password"></form></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		creds := &stubSecretStore{email: "user@example.com", password: "wrong-password", totpSeed: "JBSWY3DPEHPK3PXP"}
		err = c.SignIn(t.Context(), creds)
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("SignIn() error = %v, want %v", err, ErrInvalidCredentials)
		}
	})

	t.Run("rejected TOTP", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sign_in":
				_, _ = w.Write([]byte(`<form action="/sign_in/password"><input name="email"><input type="password" name="password"></form>`))
			case "/sign_in/password":
				_, _ = w.Write([]byte(`<form action="/sign_in/totp"><input name="otp_attempt"></form>`))
			case "/sign_in/totp":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>Invalid TOTP code<form action="/sign_in/totp"><input name="otp_attempt"></form></body></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		creds := &stubSecretStore{email: "user@example.com", password: "good-password", totpSeed: "JBSWY3DPEHPK3PXP"}
		err = c.SignIn(t.Context(), creds)
		if !errors.Is(err, ErrInvalidTOTP) {
			t.Fatalf("SignIn() error = %v, want %v", err, ErrInvalidTOTP)
		}
	})

	t.Run("interactive challenge during sign-in", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sign_in":
				_, _ = w.Write([]byte(`<form action="/sign_in/password"><input name="email"><input type="password" name="password"></form>`))
			case "/sign_in/password":
				_, _ = w.Write([]byte(`<html><body><div class="cf-turnstile">device verification required</div></body></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		creds := &stubSecretStore{email: "user@example.com", password: "good-password", totpSeed: "JBSWY3DPEHPK3PXP"}
		err = c.SignIn(t.Context(), creds)
		if !errors.Is(err, ErrInteractiveChallenge) {
			t.Fatalf("SignIn() error = %v, want %v", err, ErrInteractiveChallenge)
		}
	})
}

func TestRequestBulkRefresh(t *testing.T) {
	t.Run("explicit 200 JSON ack with CSRF header", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/accounts":
				_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="csrf-refresh-123"></head><body data-mf-authenticated="true">OK</body></html>`))
			case "/faggregation_queue2":
				if r.Method != http.MethodPost {
					t.Fatalf("method = %s, want POST", r.Method)
				}
				if accept := r.Header.Get("Accept"); !strings.Contains(accept, "text/javascript") || !strings.Contains(accept, "application/json") {
					t.Fatalf("Accept = %q, want text/javascript and application/json", accept)
				}
				if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
					t.Fatalf("X-Requested-With = %q, want XMLHttpRequest", r.Header.Get("X-Requested-With"))
				}
				if r.Header.Get("X-CSRF-Token") != "csrf-refresh-123" {
					t.Fatalf("X-CSRF-Token = %q, want csrf-refresh-123", r.Header.Get("X-CSRF-Token"))
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"queued","accounts_updating":true}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if checkErr := c.CheckSession(t.Context()); checkErr != nil {
			t.Fatalf("CheckSession() error = %v", checkErr)
		}

		ack, err := c.RequestBulkRefresh(t.Context())
		if err != nil {
			t.Fatalf("RequestBulkRefresh() error = %v", err)
		}
		if ack.Status != "queued" || !ack.AccountsUpdating {
			t.Fatalf("ack = %+v, want status=queued accounts_updating=true", ack)
		}
	})

	t.Run("explicit 200 JSON accepted boolean", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"accepted":true,"accounts_updating":true}`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		ack, err := c.RequestBulkRefresh(t.Context())
		if err != nil {
			t.Fatalf("RequestBulkRefresh() error = %v", err)
		}
		if ack.Status != "accepted" || !ack.AccountsUpdating {
			t.Fatalf("ack = %+v, want status=accepted accounts_updating=true", ack)
		}
	})

	t.Run("202 Accepted without body", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		ack, err := c.RequestBulkRefresh(t.Context())
		if err != nil {
			t.Fatalf("RequestBulkRefresh() error = %v", err)
		}
		if ack.Status != "accepted" {
			t.Fatalf("ack.Status = %q, want accepted", ack.Status)
		}
	})

	t.Run("202 Accepted with whitespace-only body", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("  \n\t "))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		ack, err := c.RequestBulkRefresh(t.Context())
		if err != nil {
			t.Fatalf("RequestBulkRefresh() error = %v", err)
		}
		if ack.Status != "accepted" {
			t.Fatalf("ack.Status = %q, want accepted", ack.Status)
		}
	})

	t.Run("202 Accepted with malformed or non-acknowledging body rejected", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{
				name: "accepted=false with mistyped numeric status",
				body: `{"accepted":false,"status":42}`,
			},
			{
				name: "accepted=true with mistyped numeric status",
				body: `{"accepted":true,"status":42}`,
			},
			{
				name: "malformed json",
				body: `{malformed`,
			},
			{
				name: "non-acknowledging json object",
				body: `{"message":"try later"}`,
			},
			{
				name: "non-empty plain HTML",
				body: `<html><body>Busy</body></html>`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusAccepted)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
				if err != nil {
					t.Fatalf("New() error = %v", err)
				}
				_, err = c.RequestBulkRefresh(t.Context())
				if !errors.Is(err, ErrUnacknowledgedRefresh) {
					t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
				}
			})
		}
	})

	t.Run("202 Accepted with JSON body", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"updating","accounts_updating":true}`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		ack, err := c.RequestBulkRefresh(t.Context())
		if err != nil {
			t.Fatalf("RequestBulkRefresh() error = %v", err)
		}
		if ack.Status != "updating" || !ack.AccountsUpdating {
			t.Fatalf("ack = %+v, want status=updating accounts_updating=true", ack)
		}
	})

	t.Run("200 queued JSON with login in informational message", func(t *testing.T) {
		var postCount atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/faggregation_queue2" {
				postCount.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"queued","accounts_updating":true,"message":"Refresh queued; some bank logins may take a moment"}`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		ack, err := c.RequestBulkRefresh(t.Context())
		if err != nil {
			t.Fatalf("RequestBulkRefresh() error = %v, want nil", err)
		}
		if ack.Status != "queued" || !ack.AccountsUpdating {
			t.Fatalf("ack = %+v, want status=queued accounts_updating=true", ack)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
	})

	t.Run("202 Accepted JSON with login in informational message", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"queued","accounts_updating":true,"message":"Refresh queued for bank login"}`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		ack, err := c.RequestBulkRefresh(t.Context())
		if err != nil {
			t.Fatalf("RequestBulkRefresh() error = %v, want nil", err)
		}
		if ack.Status != "queued" || !ack.AccountsUpdating {
			t.Fatalf("ack = %+v, want status=queued accounts_updating=true", ack)
		}
	})

	t.Run("non-acknowledged 200 JSON containing login text", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"error","message":"bank login temporarily unavailable"}`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
	})

	t.Run("200 structured HTML sign-in page", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html data-mf-page="sign_in"><form action="/sign_in/password"><input type="password" name="password"></form></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
	})

	t.Run("200 HTML notice titled Bank login temporarily unavailable", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><title>Bank login temporarily unavailable</title></head><body><h1>Bank login temporarily unavailable</h1><p>Please try again later.</p></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
	})

	t.Run("200 HTML generic code input on non-auth form", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><form action="/accounts/verify"><input name="code"></form></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
	})

	t.Run("200 HTML relative form action sign_in/password from /accounts/refresh_all", func(t *testing.T) {
		var postCount atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/accounts/refresh_all" {
				postCount.Add(1)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><form action="sign_in/password" method="post"><input type="password" name="password"></form></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:     srv.URL,
				RefreshPath: "/accounts/refresh_all",
			},
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
	})

	t.Run("200 HTML genuine sign-in form with /proxy base URL", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/proxy/faggregation_queue2" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><form action="/proxy/sign_in/password" method="post"><input type="password" name="password"></form></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL + "/proxy"}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
	})

	t.Run("200 HTML genuine sign-in form without data-mf-page", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><form action="/sign_in/password" method="post"><input type="password" name="password"></form></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
	})

	t.Run("200 HTML genuine TOTP form without data-mf-page", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><form action="/sign_in/totp" method="post"><input type="text" name="otp_attempt"></form></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
	})

	t.Run("202 Accepted containing interactive challenge", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`<html><body data-mf-challenge="true">Please verify you are human (captcha)</body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrInteractiveChallenge) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrInteractiveChallenge)
		}
	})

	t.Run("200 OK containing interactive challenge", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body data-mf-challenge="true">Please verify you are human (captcha)</body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrInteractiveChallenge) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrInteractiveChallenge)
		}
	})

	t.Run("502 Bad Gateway mentioning CAPTCHA returns ErrUnacknowledgedRefresh", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1><p>If your browser failed a CAPTCHA or upstream check, please try again later.</p></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrInteractiveChallenge) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrInteractiveChallenge", err)
		}
	})

	t.Run("202 Accepted containing structured sign-in page", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`<html><body data-mf-page="sign_in"><form action="/sign_in/password"><input type="password" name="password"></form></body></html>`))
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
	})

	t.Run("explicit accepted false JSON rejected", func(t *testing.T) {
		cases := []struct {
			name   string
			status int
			body   string
		}{
			{
				name:   "202 accepted=false status=rejected",
				status: http.StatusAccepted,
				body:   `{"accepted":false,"status":"rejected"}`,
			},
			{
				name:   "200 accepted=false status=queued",
				status: http.StatusOK,
				body:   `{"accepted":false,"status":"queued"}`,
			},
			{
				name:   "202 accepted=false status=queued",
				status: http.StatusAccepted,
				body:   `{"accepted":false,"status":"queued"}`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
				if err != nil {
					t.Fatalf("New() error = %v", err)
				}
				_, err = c.RequestBulkRefresh(t.Context())
				if !errors.Is(err, ErrUnacknowledgedRefresh) {
					t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
				}
			})
		}
	})

	t.Run("bare HTTP 200 rejected", func(t *testing.T) {
		cases := []struct {
			name string
			body string
		}{
			{name: "empty body", body: ""},
			{name: "plain text", body: "OK"},
			{name: "html page", body: "<html><body>done</body></html>"},
			{name: "unacknowledged json", body: `{"status":"ok"}`},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
				if err != nil {
					t.Fatalf("New() error = %v", err)
				}
				_, err = c.RequestBulkRefresh(t.Context())
				if !errors.Is(err, ErrUnacknowledgedRefresh) {
					t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
				}
			})
		}
	})

	t.Run("302 expired session", func(t *testing.T) {
		var postCount atomic.Int32
		var signInCalls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/faggregation_queue2":
				if r.Method == http.MethodPost {
					postCount.Add(1)
				}
				http.Redirect(w, r, "/sign_in", http.StatusFound)
			default:
				signInCalls.Add(1)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
		if signInCalls.Load() != 0 {
			t.Fatalf("redirect target calls = %d, want 0", signInCalls.Load())
		}
	})

	t.Run("302 expired session with /proxy base URL", func(t *testing.T) {
		var postCount atomic.Int32
		var signInCalls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/proxy/faggregation_queue2":
				if r.Method == http.MethodPost {
					postCount.Add(1)
				}
				http.Redirect(w, r, "/proxy/sign_in", http.StatusFound)
			default:
				signInCalls.Add(1)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL + "/proxy"}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
		if signInCalls.Load() != 0 {
			t.Fatalf("redirect target calls = %d, want 0", signInCalls.Load())
		}
	})

	t.Run("302 unprefixed /sign_in on /proxy base URL", func(t *testing.T) {
		var postCount atomic.Int32
		var signInCalls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/proxy/faggregation_queue2":
				if r.Method == http.MethodPost {
					postCount.Add(1)
				}
				http.Redirect(w, r, "/sign_in", http.StatusFound)
			default:
				signInCalls.Add(1)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL + "/proxy"}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
		if signInCalls.Load() != 0 {
			t.Fatalf("redirect target calls = %d, want 0", signInCalls.Load())
		}
	})

	t.Run("302 expired session to separate IDBaseURL", func(t *testing.T) {
		var postCount atomic.Int32
		var idCalls atomic.Int32

		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			idCalls.Add(1)
			http.NotFound(w, r)
		}))
		defer idSrv.Close()

		appSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/faggregation_queue2" {
				postCount.Add(1)
			}
			http.Redirect(w, r, idSrv.URL+"/sign_in", http.StatusFound)
		}))
		defer appSrv.Close()

		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:   appSrv.URL,
				IDBaseURL: idSrv.URL,
			},
			HTTPClient: newTestTLSClient(appSrv, idSrv),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
		if idCalls.Load() != 0 {
			t.Fatalf("ID server calls = %d, want 0", idCalls.Load())
		}
	})

	t.Run("307 to /support/login/history", func(t *testing.T) {
		var postCount atomic.Int32
		var targetCalls atomic.Int32

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/faggregation_queue2":
				if r.Method == http.MethodPost {
					postCount.Add(1)
				}
				http.Redirect(w, r, "/support/login/history", http.StatusTemporaryRedirect)
			default:
				targetCalls.Add(1)
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
		if targetCalls.Load() != 0 {
			t.Fatalf("redirect target calls = %d, want 0", targetCalls.Load())
		}
	})

	t.Run("302 expired session to separate IDBaseURL oauth authorize", func(t *testing.T) {
		var postCount atomic.Int32
		var idCalls atomic.Int32

		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			idCalls.Add(1)
			http.NotFound(w, r)
		}))
		defer idSrv.Close()

		appSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/faggregation_queue2" {
				postCount.Add(1)
			}
			http.Redirect(w, r, idSrv.URL+"/oauth/authorize", http.StatusFound)
		}))
		defer appSrv.Close()

		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:   appSrv.URL,
				IDBaseURL: idSrv.URL,
			},
			HTTPClient: newTestTLSClient(appSrv, idSrv),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrSessionExpired)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
		if idCalls.Load() != 0 {
			t.Fatalf("ID server calls = %d, want 0", idCalls.Load())
		}
	})

	t.Run("307 to unrelated path on configured IDBaseURL", func(t *testing.T) {
		var postCount atomic.Int32
		var idCalls atomic.Int32

		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			idCalls.Add(1)
			http.NotFound(w, r)
		}))
		defer idSrv.Close()

		appSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/faggregation_queue2" {
				postCount.Add(1)
			}
			http.Redirect(w, r, idSrv.URL+"/maintenance", http.StatusTemporaryRedirect)
		}))
		defer appSrv.Close()

		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:   appSrv.URL,
				IDBaseURL: idSrv.URL,
			},
			HTTPClient: newTestTLSClient(appSrv, idSrv),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
		if idCalls.Load() != 0 {
			t.Fatalf("ID server calls = %d, want 0", idCalls.Load())
		}
	})

	t.Run("ambiguous 307 and 308 redirects", func(t *testing.T) {
		cases := []struct {
			name     string
			status   int
			location string
		}{
			{
				name:     "307 to /accounts/refresh_all_v2",
				status:   http.StatusTemporaryRedirect,
				location: "/accounts/refresh_all_v2",
			},
			{
				name:     "308 to /accounts",
				status:   http.StatusPermanentRedirect,
				location: "/accounts",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var postCount atomic.Int32
				var targetCalls atomic.Int32

				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/faggregation_queue2":
						if r.Method == http.MethodPost {
							postCount.Add(1)
						}
						http.Redirect(w, r, tc.location, tc.status)
					default:
						targetCalls.Add(1)
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, newErr := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
				if newErr != nil {
					t.Fatalf("New() error = %v", newErr)
				}
				_, err := c.RequestBulkRefresh(t.Context())
				if !errors.Is(err, ErrUnacknowledgedRefresh) {
					t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
				}
				if errors.Is(err, ErrSessionExpired) {
					t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
				}
				if postCount.Load() != 1 {
					t.Fatalf("POST count = %d, want 1", postCount.Load())
				}
				if targetCalls.Load() != 0 {
					t.Fatalf("redirect target calls = %d, want 0", targetCalls.Load())
				}
			})
		}
	})

	t.Run("redirect to sign_in on unconfigured origin", func(t *testing.T) {
		var postCount atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				postCount.Add(1)
			}
			http.Redirect(w, r, "https://evil.example/sign_in", http.StatusFound)
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
	})

	t.Run("redirect without Location header", func(t *testing.T) {
		var postCount atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				postCount.Add(1)
			}
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrUnacknowledgedRefresh) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
		}
		if errors.Is(err, ErrSessionExpired) {
			t.Fatalf("RequestBulkRefresh() error = %v, should not be ErrSessionExpired", err)
		}
		if postCount.Load() != 1 {
			t.Fatalf("POST count = %d, want 1", postCount.Load())
		}
	})

	t.Run("connection hijack drop", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("ResponseWriter does not implement http.Hijacker")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatalf("Hijack() error = %v", err)
			}
			_ = conn.Close()
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		_, err = c.RequestBulkRefresh(t.Context())
		if !errors.Is(err, ErrTransportInterrupted) {
			t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrTransportInterrupted)
		}
	})

	t.Run("200 text/javascript Rails UJS bulk refresh acknowledgement", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/accounts":
				_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="csrf-ujs-123"></head><body data-mf-authenticated="true">OK</body></html>`))
			case "/faggregation_queue2":
				if r.Method != http.MethodPost {
					t.Fatalf("method = %s, want POST", r.Method)
				}
				if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
					t.Fatalf("X-Requested-With = %q, want XMLHttpRequest", r.Header.Get("X-Requested-With"))
				}
				if r.Header.Get("X-CSRF-Token") != "csrf-ujs-123" {
					t.Fatalf("X-CSRF-Token = %q, want csrf-ujs-123", r.Header.Get("X-CSRF-Token"))
				}
				if !strings.HasSuffix(r.Header.Get("Referer"), "/accounts") {
					t.Fatalf("Referer = %q, want suffix /accounts", r.Header.Get("Referer"))
				}
				if r.Header.Get("Origin") == "" {
					t.Fatal("Origin header = empty, want non-empty")
				}
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("$('[id^=js-recorrect-form-]').hide();\n$('[id^=js-recorrect-disabled-btn-]').show();\n$('[id^=js-hidden-loading-]').show();\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, err := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if checkErr := c.CheckSession(t.Context()); checkErr != nil {
			t.Fatalf("CheckSession() error = %v", checkErr)
		}

		ack, err := c.RequestBulkRefresh(t.Context())
		if err != nil {
			t.Fatalf("RequestBulkRefresh() error = %v", err)
		}
		if ack.Status != "updating" || !ack.AccountsUpdating {
			t.Fatalf("ack = %+v, want status=updating accounts_updating=true", ack)
		}
	})

	t.Run("200 non-acknowledging JavaScript and mismatched content-type rejected", func(t *testing.T) {
		cases := []struct {
			name        string
			contentType string
			body        string
		}{
			{
				name:        "alert error JS",
				contentType: "text/javascript; charset=utf-8",
				body:        `alert("refresh failed");`,
			},
			{
				name:        "location redirect JS",
				contentType: "application/javascript",
				body:        `window.location.href = "/sign_in";`,
			},
			{
				name:        "empty 200 JS",
				contentType: "text/javascript; charset=utf-8",
				body:        "   \n ",
			},
			{
				name:        "text/html containing JS marker strings",
				contentType: "text/html; charset=utf-8",
				body:        `$('[id^=js-recorrect-form-]').hide(); $('[id^=js-hidden-loading-]').show();`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", tc.contentType)
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				c, newErr := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client()})
				if newErr != nil {
					t.Fatalf("New() error = %v", newErr)
				}
				_, err := c.RequestBulkRefresh(t.Context())
				if !errors.Is(err, ErrUnacknowledgedRefresh) {
					t.Fatalf("RequestBulkRefresh() error = %v, want %v", err, ErrUnacknowledgedRefresh)
				}
			})
		}
	})
}

func TestScrubbingOfCredentialsInErrors(t *testing.T) {
	const (
		secretEmail    = "secret.user@example.com"
		secretPassword = "my-top-secret-password-42"
		secretSeed     = "JBSWY3DPEHPK3PXP"
	)

	t.Run("server 500 body echoing credentials does not leak", func(t *testing.T) {
		fixedNow := time.Date(2026, 6, 1, 12, 0, 15, 0, time.UTC)
		expectedTOTP, err := totp.Generate(secretSeed, fixedNow)
		if err != nil {
			t.Fatalf("totp.Generate() error = %v", err)
		}

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sign_in":
				_, _ = w.Write([]byte(`<form action="/sign_in/password"><input name="email"><input type="password" name="password"></form>`))
			case "/sign_in/password":
				_, _ = w.Write([]byte(`<form action="/sign_in/totp"><input name="otp_attempt"></form>`))
			case "/sign_in/totp":
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = fmt.Fprintf(w, "internal error email=%s password=%s otp=%s seed=%s", secretEmail, secretPassword, expectedTOTP, secretSeed)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		scrubber := redact.NewScrubber()
		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: srv.URL},
			HTTPClient: srv.Client(),
			Clock:      clock.NewFixed(fixedNow),
			Scrubber:   scrubber,
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{email: secretEmail, password: secretPassword, totpSeed: secretSeed}
		signInErr := c.SignIn(t.Context(), creds)
		if signInErr == nil {
			t.Fatal("SignIn() succeeded on 500, want error")
		}
		errMsg := signInErr.Error()
		for _, secret := range []string{secretEmail, secretPassword, secretSeed, expectedTOTP} {
			if strings.Contains(errMsg, secret) {
				t.Fatalf("error leaked secret %q: %s", secret, errMsg)
			}
		}
	})

	t.Run("transport error echoing credentials is scrubbed", func(t *testing.T) {
		scrubber := redact.NewScrubber()
		callCount := 0
		c, err := New(Config{
			Endpoints: Endpoints{BaseURL: "https://example.test"},
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					callCount++
					if callCount == 1 {
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       ioNopCloser(`<form action="/sign_in/password"><input name="email"><input type="password" name="password"></form>`),
							Header:     make(http.Header),
							Request:    req,
						}, nil
					}
					return nil, fmt.Errorf("echoed email=%s password=%s", secretEmail, secretPassword)
				}),
			},
			Scrubber: scrubber,
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{email: secretEmail, password: secretPassword, totpSeed: secretSeed}
		signInErr := c.SignIn(t.Context(), creds)
		if !errors.Is(signInErr, ErrTransportInterrupted) {
			t.Fatalf("SignIn() error = %v, want %v", signInErr, ErrTransportInterrupted)
		}
		errMsg := signInErr.Error()
		if strings.Contains(errMsg, secretEmail) || strings.Contains(errMsg, secretPassword) {
			t.Fatalf("returned error leaked secret: %s", errMsg)
		}
		if !strings.Contains(errMsg, "[REDACTED]") {
			t.Fatalf("returned error should contain [REDACTED]: %s", errMsg)
		}
	})
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{Endpoints: Endpoints{BaseURL: "://bad-url"}}); err == nil {
		t.Fatal("New() with invalid BaseURL succeeded, want error")
	}
	if _, err := New(Config{Endpoints: Endpoints{BaseURL: "ftp://moneyforward.com"}}); err == nil {
		t.Fatal("New() with ftp BaseURL succeeded, want error")
	}
}

func TestSignIn_ApprovedFormDestinations(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 15, 0, time.UTC)
	const (
		userEmail    = "alice@example.com"
		userPassword = "super-secret-password-99"
		totpSeed     = "JBSWY3DPEHPK3PXP"
	)

	t.Run("relative password and totp actions", func(t *testing.T) {
		var appSrv *httptest.Server
		var passwordHit atomic.Bool
		var totpHit atomic.Bool

		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				_, _ = w.Write([]byte(`<form action="password" method="post"><input name="email"><input type="password" name="password"></form>`))
			case r.Method == http.MethodPost && r.URL.Path == "/password":
				passwordHit.Store(true)
				_, _ = w.Write([]byte(`<form action="/sign_in/totp" method="post"><input name="otp_attempt"></form>`))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/totp":
				totpHit.Store(true)
				http.Redirect(w, r, appSrv.URL+"/auth/callback", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer idSrv.Close()

		appSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/auth/callback":
				http.Redirect(w, r, "/accounts", http.StatusFound)
			case "/accounts":
				_, _ = w.Write([]byte(`<html><body data-mf-authenticated="true">OK</body></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer appSrv.Close()

		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:   appSrv.URL,
				IDBaseURL: idSrv.URL,
			},
			HTTPClient: newTestTLSClient(appSrv, idSrv),
			Clock:      clock.NewFixed(fixedNow),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: totpSeed}
		if signInErr := c.SignIn(t.Context(), creds); signInErr != nil {
			t.Fatalf("SignIn() error = %v, want nil", signInErr)
		}
		if !passwordHit.Load() || !totpHit.Load() {
			t.Fatalf("expected password and totp handlers hit (password=%v, totp=%v)", passwordHit.Load(), totpHit.Load())
		}
	})

	t.Run("explicit configured IDBaseURL and BaseURL absolute actions", func(t *testing.T) {
		var srvApp *httptest.Server
		var srvID *httptest.Server
		var passwordHit atomic.Bool
		var totpHit atomic.Bool

		srvID = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				_, _ = fmt.Fprintf(w, `<form action="%s/sign_in/password" method="post"><input name="email"><input type="password" name="password"></form>`, srvID.URL)
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/password":
				passwordHit.Store(true)
				_, _ = fmt.Fprintf(w, `<form action="%s/totp_submit" method="post"><input name="otp_attempt"></form>`, srvApp.URL)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srvID.Close()

		srvApp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/totp_submit":
				totpHit.Store(true)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>Signed in</body></html>`))
			case r.Method == http.MethodGet && r.URL.Path == "/accounts":
				_, _ = w.Write([]byte(`<html><body data-mf-authenticated="true">OK</body></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srvApp.Close()

		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:   srvApp.URL,
				IDBaseURL: srvID.URL,
			},
			HTTPClient: newTestTLSClient(srvApp, srvID),
			Clock:      clock.NewFixed(fixedNow),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: totpSeed}
		if signInErr := c.SignIn(t.Context(), creds); signInErr != nil {
			t.Fatalf("SignIn() error = %v, want nil", signInErr)
		}
		if !passwordHit.Load() || !totpHit.Load() {
			t.Fatalf("expected password and totp handlers hit (password=%v, totp=%v)", passwordHit.Load(), totpHit.Load())
		}
	})

	t.Run("explicit matching port on https default 443", func(t *testing.T) {
		var sawPassword, sawTOTP, sawAccounts bool

		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:   "https://app.example.test",
				IDBaseURL: "https://id.example.test",
			},
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					switch {
					case req.Method == http.MethodGet && req.URL.String() == "https://id.example.test/sign_in":
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       ioNopCloser(`<form action="https://id.example.test:443/sign_in/password"><input name="email"><input type="password" name="password"></form>`),
							Header:     make(http.Header),
							Request:    req,
						}, nil
					case req.Method == http.MethodPost && req.URL.String() == "https://id.example.test:443/sign_in/password":
						sawPassword = true
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       ioNopCloser(`<form action="https://app.example.test:443/sign_in/totp"><input name="otp_attempt"></form>`),
							Header:     make(http.Header),
							Request:    req,
						}, nil
					case req.Method == http.MethodPost && req.URL.String() == "https://app.example.test:443/sign_in/totp":
						sawTOTP = true
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       ioNopCloser(`<html><body>OK</body></html>`),
							Header:     make(http.Header),
							Request:    req,
						}, nil
					case req.Method == http.MethodGet && req.URL.String() == "https://app.example.test/accounts":
						sawAccounts = true
						return &http.Response{
							StatusCode: http.StatusOK,
							Body:       ioNopCloser(`<html><body data-mf-authenticated="true">OK</body></html>`),
							Header:     make(http.Header),
							Request:    req,
						}, nil
					default:
						return nil, fmt.Errorf("unexpected request: %s %s", req.Method, req.URL.String())
					}
				}),
			},
			Clock: clock.NewFixed(fixedNow),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: totpSeed}
		if signInErr := c.SignIn(t.Context(), creds); signInErr != nil {
			t.Fatalf("SignIn() error = %v, want nil", signInErr)
		}
		if !sawPassword || !sawTOTP || !sawAccounts {
			t.Fatalf("missing expected requests: password=%v totp=%v accounts=%v", sawPassword, sawTOTP, sawAccounts)
		}
	})
}

func TestSignIn_RejectedPasswordFormDestinations(t *testing.T) {
	const registeredSecret = "registered-secret-value-xyz"

	evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("evil server unexpectedly received request: %s %s", r.Method, r.URL.String())
	}))
	defer evilSrv.Close()

	evilURL, err := url.Parse(evilSrv.URL)
	if err != nil {
		t.Fatalf("url.Parse(evilSrv.URL) error = %v", err)
	}

	var idHost string
	var idPort string
	var currentAction string

	idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/sign_in" {
			_, _ = fmt.Fprintf(w, `<form action="%s" method="post"><input name="email"><input type="password" name="password"></form>`, currentAction)
			return
		}
		t.Errorf("id server received unexpected request: %s %s", r.Method, r.URL.String())
		http.NotFound(w, r)
	}))
	defer idSrv.Close()

	idURL, err := url.Parse(idSrv.URL)
	if err != nil {
		t.Fatalf("url.Parse(idSrv.URL) error = %v", err)
	}
	idHost = idURL.Hostname()
	idPort = idURL.Port()

	differentPort := "65534"
	if idPort == differentPort {
		differentPort = "65533"
	}

	cases := []struct {
		name   string
		action string
	}{
		{
			name:   "external origin",
			action: evilSrv.URL + "/steal?secret=" + registeredSecret,
		},
		{
			name:   "protocol-relative external origin",
			action: "//" + evilURL.Host + "/steal?secret=" + registeredSecret,
		},
		{
			name:   "scheme downgrade on same host",
			action: "http://" + idURL.Host + "/steal?secret=" + registeredSecret,
		},
		{
			name:   "different port on same host",
			action: "https://" + idHost + ":" + differentPort + "/steal?secret=" + registeredSecret,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			currentAction = tc.action
			scrubber := redact.NewScrubber()
			scrubber.Add(registeredSecret)

			c, newErr := New(Config{
				Endpoints:  Endpoints{BaseURL: idSrv.URL},
				HTTPClient: newTestTLSClient(idSrv, evilSrv),
				Scrubber:   scrubber,
			})
			if newErr != nil {
				t.Fatalf("New() error = %v", newErr)
			}

			creds := &stubSecretStore{
				email:    "alice@example.com",
				password: "super-secret-password",
				totpSeed: "JBSWY3DPEHPK3PXP",
			}

			signInErr := c.SignIn(t.Context(), creds)
			if !errors.Is(signInErr, errDisallowedOrigin) {
				t.Fatalf("SignIn() error = %v, want %v", signInErr, errDisallowedOrigin)
			}
			if strings.Contains(signInErr.Error(), registeredSecret) {
				t.Fatalf("error leaked registered secret: %s", signInErr.Error())
			}
			if !strings.Contains(signInErr.Error(), "[REDACTED]") {
				t.Fatalf("error should contain [REDACTED]: %s", signInErr.Error())
			}
			if creds.emailCalls.Load() != 0 || creds.passCalls.Load() != 0 || creds.totpCalls.Load() != 0 {
				t.Fatalf("credentials accessed despite rejected destination: email=%d pass=%d totp=%d",
					creds.emailCalls.Load(), creds.passCalls.Load(), creds.totpCalls.Load())
			}
		})
	}
}

func TestSignIn_RejectedTOTPFormDestination(t *testing.T) {
	var evilCalls atomic.Int32
	evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		evilCalls.Add(1)
		t.Errorf("evil server unexpectedly received request: %s %s", r.Method, r.URL.String())
	}))
	defer evilSrv.Close()

	idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
			_, _ = w.Write([]byte(`<form action="/sign_in/password" method="post"><input name="email"><input type="password" name="password"></form>`))
		case r.Method == http.MethodPost && r.URL.Path == "/sign_in/password":
			_, _ = fmt.Fprintf(w, `<form action="%s/steal-totp" method="post"><input name="otp_attempt"></form>`, evilSrv.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer idSrv.Close()

	c, err := New(Config{
		Endpoints:  Endpoints{BaseURL: idSrv.URL},
		HTTPClient: newTestTLSClient(idSrv, evilSrv),
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	creds := &stubSecretStore{
		email:    "alice@example.com",
		password: "super-secret-password",
		totpSeed: "JBSWY3DPEHPK3PXP",
	}

	signInErr := c.SignIn(t.Context(), creds)
	if !errors.Is(signInErr, errDisallowedOrigin) {
		t.Fatalf("SignIn() error = %v, want %v", signInErr, errDisallowedOrigin)
	}
	if evilCalls.Load() != 0 {
		t.Fatalf("evil server received %d requests, want 0", evilCalls.Load())
	}
	if creds.totpCalls.Load() != 0 {
		t.Fatalf("TOTPSeed calls = %d, want 0", creds.totpCalls.Load())
	}
}

func TestSignIn_RejectedRedirects(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 15, 0, time.UTC)

	t.Run("GET /sign_in redirects to external origin", func(t *testing.T) {
		var evilCalls atomic.Int32
		evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			evilCalls.Add(1)
		}))
		defer evilSrv.Close()

		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evilSrv.URL+"/phish", http.StatusFound)
		}))
		defer idSrv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: idSrv.URL},
			HTTPClient: newTestTLSClient(idSrv, evilSrv),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{email: "alice@example.com", password: "pw", totpSeed: "JBSWY3DPEHPK3PXP"}
		signInErr := c.SignIn(t.Context(), creds)
		if !errors.Is(signInErr, errDisallowedOrigin) {
			t.Fatalf("SignIn() error = %v, want %v", signInErr, errDisallowedOrigin)
		}
		if errors.Is(signInErr, ErrTransportInterrupted) {
			t.Fatalf("SignIn() error should not wrap ErrTransportInterrupted: %v", signInErr)
		}
		if evilCalls.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilCalls.Load())
		}
	})

	t.Run("POST /sign_in/password 307 redirects to external origin", func(t *testing.T) {
		var evilCalls atomic.Int32
		evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			evilCalls.Add(1)
		}))
		defer evilSrv.Close()

		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				_, _ = w.Write([]byte(`<form action="/sign_in/password" method="post"><input name="email"><input type="password" name="password"></form>`))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/password":
				http.Redirect(w, r, evilSrv.URL+"/steal-pw", http.StatusTemporaryRedirect)
			default:
				http.NotFound(w, r)
			}
		}))
		defer idSrv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: idSrv.URL},
			HTTPClient: newTestTLSClient(idSrv, evilSrv),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{email: "alice@example.com", password: "pw", totpSeed: "JBSWY3DPEHPK3PXP"}
		signInErr := c.SignIn(t.Context(), creds)
		if !errors.Is(signInErr, errDisallowedOrigin) {
			t.Fatalf("SignIn() error = %v, want %v", signInErr, errDisallowedOrigin)
		}
		if errors.Is(signInErr, ErrTransportInterrupted) {
			t.Fatalf("SignIn() error should not wrap ErrTransportInterrupted: %v", signInErr)
		}
		if evilCalls.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilCalls.Load())
		}
	})

	t.Run("POST /sign_in/totp 302 redirects to external origin", func(t *testing.T) {
		var evilCalls atomic.Int32
		evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			evilCalls.Add(1)
		}))
		defer evilSrv.Close()

		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				_, _ = w.Write([]byte(`<form action="/sign_in/password" method="post"><input name="email"><input type="password" name="password"></form>`))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/password":
				_, _ = w.Write([]byte(`<form action="/sign_in/totp" method="post"><input name="otp_attempt"></form>`))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/totp":
				http.Redirect(w, r, evilSrv.URL+"/steal-totp", http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer idSrv.Close()

		c, err := New(Config{
			Endpoints:  Endpoints{BaseURL: idSrv.URL},
			HTTPClient: newTestTLSClient(idSrv, evilSrv),
			Clock:      clock.NewFixed(fixedNow),
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}

		creds := &stubSecretStore{email: "alice@example.com", password: "pw", totpSeed: "JBSWY3DPEHPK3PXP"}
		signInErr := c.SignIn(t.Context(), creds)
		if !errors.Is(signInErr, errDisallowedOrigin) {
			t.Fatalf("SignIn() error = %v, want %v", signInErr, errDisallowedOrigin)
		}
		if errors.Is(signInErr, ErrTransportInterrupted) {
			t.Fatalf("SignIn() error should not wrap ErrTransportInterrupted: %v", signInErr)
		}
		if evilCalls.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilCalls.Load())
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func ioNopCloser(s string) *stringReadCloser {
	return &stringReadCloser{Reader: strings.NewReader(s)}
}

type stringReadCloser struct {
	*strings.Reader
}

func (*stringReadCloser) Close() error { return nil }

func doTestRequest(t *testing.T, c *Client, method, rawURL string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, rawURL, nil)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext(%s %s): %v", method, rawURL, err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		t.Fatalf("httpClient.Do(%s %s): %v", method, rawURL, err)
	}
	_ = resp.Body.Close()
	return resp.Header.Get("X-Seen-Cookie")
}

func TestCookieScopeAndDefaultPathAcrossReload(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2020, 3, 15, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFixed(fixedNow)

	makeClient := func(initial []state.StoredCookie, setCookiesByPath map[string][]string) *Client {
		t.Helper()
		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL:   "https://app.example.test",
				IDBaseURL: "https://id.example.test",
			},
			Clock:          clk,
			InitialCookies: initial,
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					hdr := make(http.Header)
					hdr.Set("X-Seen-Cookie", req.Header.Get("Cookie"))
					for _, sc := range setCookiesByPath[req.URL.Host+req.URL.Path] {
						hdr.Add("Set-Cookie", sc)
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       ioNopCloser("ok"),
						Header:     hdr,
						Request:    req,
					}, nil
				}),
			},
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		return c
	}

	t.Run("host-only vs domain cookie scope across reload", func(t *testing.T) {
		c1 := makeClient(nil, map[string][]string{
			"app.example.test/accounts": {
				"host_only=hval; Path=/; HttpOnly; Secure",
				"shared=sval; Domain=example.test; Path=/; Secure",
				"rejected_ps=bad; Domain=test; Path=/",
				"rejected_other=bad; Domain=other.test; Path=/",
			},
		})

		doTestRequest(t, c1, http.MethodGet, "https://app.example.test/accounts")
		exported := c1.ExportCookies()
		if len(exported) != 2 {
			t.Fatalf("ExportCookies() len = %d, want 2 (%+v)", len(exported), exported)
		}

		// Reload into a fresh Client using exported cookies.
		c2 := makeClient(exported, nil)

		if got := doTestRequest(t, c2, http.MethodGet, "https://app.example.test/accounts"); got != "host_only=hval; shared=sval" {
			t.Fatalf("app.example.test Cookie = %q, want %q", got, "host_only=hval; shared=sval")
		}
		if got := doTestRequest(t, c2, http.MethodGet, "https://sub.app.example.test/accounts"); got != "shared=sval" {
			t.Fatalf("sub.app.example.test Cookie = %q, want %q", got, "shared=sval")
		}
		if got := doTestRequest(t, c2, http.MethodGet, "https://id.example.test/sign_in"); got != "shared=sval" {
			t.Fatalf("id.example.test Cookie = %q, want %q", got, "shared=sval")
		}
		if got := doTestRequest(t, c2, http.MethodGet, "https://example.test/"); got != "shared=sval" {
			t.Fatalf("example.test Cookie = %q, want %q", got, "shared=sval")
		}
	})

	t.Run("default path from request URL, reload, rotation, and deletion", func(t *testing.T) {
		c1 := makeClient(nil, map[string][]string{
			"app.example.test/sign_in/password": {
				"step=v1; HttpOnly; Secure",
			},
		})

		doTestRequest(t, c1, http.MethodPost, "https://app.example.test/sign_in/password")
		exported := c1.ExportCookies()
		if len(exported) != 1 {
			t.Fatalf("ExportCookies() len = %d, want 1 (%+v)", len(exported), exported)
		}
		if exported[0].Path != "/sign_in" || !exported[0].HostOnly || exported[0].Domain != "app.example.test" {
			t.Fatalf("exported cookie = %+v, want Path=/sign_in HostOnly=true Domain=app.example.test", exported[0])
		}

		// Reload and verify path matching.
		c2 := makeClient(exported, map[string][]string{
			"app.example.test/sign_in/totp": {
				"step=v2; HttpOnly; Secure",
			},
		})
		if got := doTestRequest(t, c2, http.MethodGet, "https://app.example.test/accounts"); got != "" {
			t.Fatalf("/accounts Cookie = %q, want empty", got)
		}
		if got := doTestRequest(t, c2, http.MethodGet, "https://app.example.test/sign_in"); got != "step=v1" {
			t.Fatalf("/sign_in Cookie = %q, want %q", got, "step=v1")
		}
		if got := doTestRequest(t, c2, http.MethodPost, "https://app.example.test/sign_in/totp"); got != "step=v1" {
			t.Fatalf("/sign_in/totp Cookie = %q, want %q", got, "step=v1")
		}

		// Verify rotation updated the single /sign_in cookie cleanly.
		rotated := c2.ExportCookies()
		if len(rotated) != 1 || rotated[0].Value != "v2" || rotated[0].Path != "/sign_in" {
			t.Fatalf("rotated cookies = %+v, want single step=v2 at /sign_in", rotated)
		}

		// Delete from /sign_in/totp without Path using Max-Age=-1.
		c3 := makeClient(rotated, map[string][]string{
			"app.example.test/sign_in/totp": {
				"step=; Max-Age=-1",
			},
		})
		doTestRequest(t, c3, http.MethodPost, "https://app.example.test/sign_in/totp")
		if afterDel := c3.ExportCookies(); len(afterDel) != 0 {
			t.Fatalf("ExportCookies() after deletion = %+v, want empty", afterDel)
		}
		if got := doTestRequest(t, c3, http.MethodGet, "https://app.example.test/sign_in"); got != "" {
			t.Fatalf("/sign_in Cookie after deletion = %q, want empty", got)
		}
	})

	t.Run("legacy cookies without host_only and with FixedClock in the past", func(t *testing.T) {
		legacyCookies := []state.StoredCookie{
			{
				Name:    "legacy_no_domain",
				Value:   "v_nodom",
				Path:    "",
				Expires: fixedNow.Add(2 * time.Hour),
				Secure:  true,
			},
			{
				Name:    "legacy_domain",
				Value:   "v_dom",
				Path:    "/",
				Domain:  "example.test",
				Expires: fixedNow.Add(2 * time.Hour),
				Secure:  true,
			},
			{
				Name:    "legacy_dot_domain",
				Value:   "v_dot",
				Path:    "/",
				Domain:  ".example.test",
				Expires: fixedNow.Add(2 * time.Hour),
				Secure:  true,
			},
		}

		c := makeClient(legacyCookies, nil)

		if got := doTestRequest(t, c, http.MethodGet, "https://app.example.test/accounts"); got != "legacy_no_domain=v_nodom; legacy_domain=v_dom; legacy_dot_domain=v_dot" {
			t.Fatalf("app.example.test Cookie = %q", got)
		}
		if got := doTestRequest(t, c, http.MethodGet, "https://id.example.test/sign_in"); got != "legacy_domain=v_dom; legacy_dot_domain=v_dot" {
			t.Fatalf("id.example.test Cookie = %q", got)
		}
		if got := doTestRequest(t, c, http.MethodGet, "https://example.test/"); got != "legacy_domain=v_dom; legacy_dot_domain=v_dot" {
			t.Fatalf("example.test Cookie = %q", got)
		}

		exported := c.ExportCookies()
		if len(exported) != 3 {
			t.Fatalf("ExportCookies() len = %d, want 3 (%+v)", len(exported), exported)
		}
		for _, sc := range exported {
			switch sc.Name {
			case "legacy_no_domain":
				if sc.Domain != "app.example.test" || !sc.HostOnly || sc.Path != "/" {
					t.Fatalf("normalized legacy_no_domain = %+v", sc)
				}
			case "legacy_domain", "legacy_dot_domain":
				if sc.Domain != "example.test" || sc.HostOnly || sc.Path != "/" {
					t.Fatalf("normalized %s = %+v", sc.Name, sc)
				}
			}
		}
	})
}

func TestCookieMaxAgePrecedenceOverExpires(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clk := clock.NewFixed(fixedNow)

	makeClient := func(initial []state.StoredCookie, setCookiesByPath map[string][]string) *Client {
		t.Helper()
		c, err := New(Config{
			Endpoints: Endpoints{
				BaseURL: "https://app.example.test",
			},
			Clock:          clk,
			InitialCookies: initial,
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					hdr := make(http.Header)
					hdr.Set("X-Seen-Cookie", req.Header.Get("Cookie"))
					for _, sc := range setCookiesByPath[req.URL.Path] {
						hdr.Add("Set-Cookie", sc)
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       ioNopCloser("ok"),
						Header:     hdr,
						Request:    req,
					}, nil
				}),
			},
		})
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		return c
	}

	t.Run("positive Max-Age overrides past Expires and survives reload", func(t *testing.T) {
		c1 := makeClient(nil, map[string][]string{
			"/accounts": {
				"sid=live-max-age; Path=/; Max-Age=3600; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
			},
		})

		doTestRequest(t, c1, http.MethodGet, "https://app.example.test/accounts")
		exported := c1.ExportCookies()
		if len(exported) != 1 {
			t.Fatalf("ExportCookies() len = %d, want 1 (%+v)", len(exported), exported)
		}
		wantExpires := fixedNow.Add(3600 * time.Second)
		if exported[0].Name != "sid" || exported[0].Value != "live-max-age" || !exported[0].Expires.Equal(wantExpires) {
			t.Fatalf("exported cookie = %+v, want sid=live-max-age Expires=%v", exported[0], wantExpires)
		}

		c2 := makeClient(exported, nil)
		if got := doTestRequest(t, c2, http.MethodGet, "https://app.example.test/accounts"); got != "sid=live-max-age" {
			t.Fatalf("reloaded request Cookie = %q, want %q", got, "sid=live-max-age")
		}
	})

	t.Run("negative Max-Age deletes cookie even with future Expires", func(t *testing.T) {
		futureExpires := fixedNow.Add(48 * time.Hour).UTC().Format(http.TimeFormat)
		c := makeClient([]state.StoredCookie{
			{
				Name:     "sid",
				Value:    "existing-val",
				Path:     "/",
				Domain:   "app.example.test",
				HostOnly: true,
				Expires:  fixedNow.Add(24 * time.Hour),
			},
		}, map[string][]string{
			"/logout": {
				"sid=ignored; Path=/; Max-Age=-1; Expires=" + futureExpires,
			},
		})

		doTestRequest(t, c, http.MethodPost, "https://app.example.test/logout")
		if exported := c.ExportCookies(); len(exported) != 0 {
			t.Fatalf("ExportCookies() after Max-Age=-1 = %+v, want empty", exported)
		}
		if got := doTestRequest(t, c, http.MethodGet, "https://app.example.test/accounts"); got != "" {
			t.Fatalf("Cookie after Max-Age=-1 = %q, want empty", got)
		}
	})
}

func renderMFIDSPAPage(csrf, mainID, authParamsJSON, authQueryJSON, emailJSON string) string {
	if authParamsJSON == "" {
		authParamsJSON = `{}`
	}
	if authQueryJSON == "" {
		authQueryJSON = `""`
	}
	if emailJSON == "" {
		emailJSON = `null`
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="ja">
<head>
<script>
window.gon={};gon.emailValue=%s;gon.authorizationParams=%s;gon.authorizationParamsQueryString=%s;
</script>
<meta name="csrf-token" content="%s" />
</head>
<body>
<main id="%s"></main>
</body>
</html>`, emailJSON, authParamsJSON, authQueryJSON, csrf, mainID)
}

func TestSignIn_MFIDSPATwoStepOAuthFlow(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 12, 3, 25, 0, 0, time.UTC)
	clk := clock.NewFixed(fixedNow)
	seed := "JBSWY3DPEHPK3PXP"
	expectedTOTP, err := totp.Generate(seed, fixedNow)
	if err != nil {
		t.Fatalf("totp.Generate() error = %v", err)
	}

	const (
		userEmail    = "alice@example.com"
		userPassword = "super-secret-password-99"
		oauthState   = "state-xyz-123"
		oauthCode    = "auth-code-abc"
		clientID     = "client-id-123"
	)

	t.Run("full dual-origin OAuth, two-step email+password, TOTP, and passkey promo skip", func(t *testing.T) {
		var appSrv *httptest.Server
		var idSrv *httptest.Server
		var sawAppSignIn, sawOAuthAuth, sawEmailPost, sawPasswordPost, sawTOTPPost, sawPasskeySkip, sawCallback atomic.Bool

		idSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectURI := appSrv.URL + "/auth/mfid/callback"
			authParamsJSON := fmt.Sprintf(
				`{"clientId":%q,"redirectUri":%q,"responseType":"code","scope":"openid email","state":%q,"codeChallenge":"chal-1","codeChallengeMethod":"S256","nonce":"nonce-1"}`,
				clientID, redirectURI, oauthState,
			)
			rawQuery := url.Values{
				"client_id":             {clientID},
				"code_challenge":        {"chal-1"},
				"code_challenge_method": {"S256"},
				"nonce":                 {"nonce-1"},
				"redirect_uri":          {redirectURI},
				"response_type":         {"code"},
				"scope":                 {"openid email"},
				"state":                 {oauthState},
			}.Encode()
			authQueryJSON := fmt.Sprintf("%q", rawQuery)
			authQueryJSON = strings.ReplaceAll(authQueryJSON, "&", `\u0026`)

			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				if r.URL.Query().Get("client_id") == "" {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-uninit", "js-no-auth-sessions-new", "{}", `""`, "null")))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-email-1", "js-no-auth-sessions-new", authParamsJSON, authQueryJSON, "null")))

			case r.Method == http.MethodGet && r.URL.Path == "/oauth/authorize":
				sawOAuthAuth.Store(true)
				if got := r.URL.Query().Get("state"); got != oauthState {
					t.Errorf("oauth state = %q, want %q", got, oauthState)
				}
				http.Redirect(w, r, "/sign_in?"+rawQuery, http.StatusFound)

			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/email":
				sawEmailPost.Store(true)
				if parseErr := r.ParseForm(); parseErr != nil {
					t.Fatalf("ParseForm email: %v", parseErr)
				}
				if got := r.FormValue("authenticity_token"); got != "csrf-email-1" {
					t.Fatalf("email csrf = %q, want csrf-email-1", got)
				}
				if got := r.FormValue("_method"); got != "post" {
					t.Fatalf("email _method = %q, want post", got)
				}
				if got := r.FormValue("mfid_user[email]"); got != userEmail {
					t.Fatalf("email = %q, want %q", got, userEmail)
				}
				if got := r.FormValue("clientId"); got != clientID {
					t.Fatalf("email clientId = %q, want %q", got, clientID)
				}
				if got := r.FormValue("state"); got != oauthState {
					t.Fatalf("email state = %q, want %q", got, oauthState)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-pw-2", "js-no-auth-sessions-password", authParamsJSON, authQueryJSON, fmt.Sprintf("%q", userEmail))))

			case r.Method == http.MethodPost && r.URL.Path == "/sign_in":
				sawPasswordPost.Store(true)
				if parseErr := r.ParseForm(); parseErr != nil {
					t.Fatalf("ParseForm password: %v", parseErr)
				}
				if got := r.FormValue("authenticity_token"); got != "csrf-pw-2" {
					t.Fatalf("password csrf = %q, want csrf-pw-2", got)
				}
				if got := r.FormValue("_method"); got != "post" {
					t.Fatalf("password _method = %q, want post", got)
				}
				if got := r.FormValue("mfid_user[email]"); got != userEmail {
					t.Fatalf("password email = %q, want %q", got, userEmail)
				}
				if got := r.FormValue("mfid_user[password]"); got != userPassword {
					t.Fatalf("password mismatch")
				}
				if got := r.FormValue("codeChallenge"); got != "chal-1" {
					t.Fatalf("password codeChallenge = %q, want chal-1", got)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-totp-3", "js-no-auth-two-factor-auths-totp", authParamsJSON, authQueryJSON, "null")))

			case r.Method == http.MethodPost && r.URL.Path == "/two_factor_auth":
				sawTOTPPost.Store(true)
				if parseErr := r.ParseForm(); parseErr != nil {
					t.Fatalf("ParseForm totp: %v", parseErr)
				}
				if got := r.FormValue("authenticity_token"); got != "csrf-totp-3" {
					t.Fatalf("totp csrf = %q, want csrf-totp-3", got)
				}
				if got := r.FormValue("_method"); got != "post" {
					t.Fatalf("totp _method = %q, want post", got)
				}
				if got := r.FormValue("otp_attempt"); got != expectedTOTP {
					t.Fatalf("otp_attempt = %q, want %q", got, expectedTOTP)
				}
				if got := r.FormValue("nonce"); got != "nonce-1" {
					t.Fatalf("totp nonce = %q, want nonce-1", got)
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-promo-4", "js-mfid-users-passkey-promotions-show", authParamsJSON, authQueryJSON, "null")))

			case r.Method == http.MethodGet && r.URL.Path == "/passkey_promotion/finalize_passkey_setup":
				sawPasskeySkip.Store(true)
				if got := r.URL.Query().Get("state"); got != oauthState {
					t.Fatalf("passkey skip state = %q, want %q", got, oauthState)
				}
				http.Redirect(w, r, redirectURI+"?code="+oauthCode+"&state="+oauthState, http.StatusFound)

			default:
				http.NotFound(w, r)
			}
		}))
		defer idSrv.Close()

		appSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sign_in":
				sawAppSignIn.Store(true)
				http.SetCookie(w, &http.Cookie{
					Name:     "_oauth_state",
					Value:    oauthState,
					Path:     "/",
					HttpOnly: true,
					Secure:   true,
				})
				http.Redirect(w, r, idSrv.URL+"/oauth/authorize?client_id="+clientID+"&state="+oauthState, http.StatusFound)

			case "/auth/mfid/callback":
				sawCallback.Store(true)
				stateCookie, cErr := r.Cookie("_oauth_state")
				if cErr != nil || stateCookie.Value != oauthState {
					t.Fatalf("missing or wrong _oauth_state cookie: %v", cErr)
				}
				if got := r.URL.Query().Get("code"); got != oauthCode {
					t.Fatalf("callback code = %q, want %q", got, oauthCode)
				}
				http.SetCookie(w, &http.Cookie{
					Name:     "_mf_session",
					Value:    "spa-session-ok",
					Path:     "/",
					HttpOnly: true,
					Secure:   true,
				})
				http.Redirect(w, r, "/accounts", http.StatusFound)

			case "/accounts":
				sessCookie, cErr := r.Cookie("_mf_session")
				if cErr != nil || sessCookie.Value != "spa-session-ok" {
					http.Redirect(w, r, "/sign_in", http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body data-mf-authenticated="true"><div id="accounts_summary">OK</div></body></html>`))

			default:
				http.NotFound(w, r)
			}
		}))
		defer appSrv.Close()

		c, newErr := New(Config{
			Endpoints: Endpoints{
				BaseURL:   appSrv.URL,
				IDBaseURL: idSrv.URL,
			},
			HTTPClient: newTestTLSClient(appSrv, idSrv),
			Clock:      clk,
		})
		if newErr != nil {
			t.Fatalf("New() error = %v", newErr)
		}

		creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: seed}
		if signInErr := c.SignIn(t.Context(), creds); signInErr != nil {
			t.Fatalf("SignIn() error = %v, want nil", signInErr)
		}

		if !sawAppSignIn.Load() || !sawOAuthAuth.Load() || !sawEmailPost.Load() || !sawPasswordPost.Load() || !sawTOTPPost.Load() || !sawPasskeySkip.Load() || !sawCallback.Load() {
			t.Fatalf("missing expected flow steps: appSignIn=%v oauth=%v email=%v pw=%v totp=%v passkeySkip=%v callback=%v",
				sawAppSignIn.Load(), sawOAuthAuth.Load(), sawEmailPost.Load(), sawPasswordPost.Load(), sawTOTPPost.Load(), sawPasskeySkip.Load(), sawCallback.Load())
		}
		if creds.emailCalls.Load() != 1 || creds.passCalls.Load() != 1 || creds.totpCalls.Load() != 1 {
			t.Fatalf("credential calls = (email=%d pass=%d totp=%d), want (1, 1, 1)",
				creds.emailCalls.Load(), creds.passCalls.Load(), creds.totpCalls.Load())
		}
	})

	t.Run("invalid email on SPA email stage does not read password or TOTP", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-1", "js-no-auth-sessions-new", `{"state":"s1"}`, `""`, "null")))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/email":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-1b", "js-no-auth-sessions-new", `{"state":"s1"}`, `""`, "null")))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, newErr := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client(), Clock: clk})
		if newErr != nil {
			t.Fatalf("New() error = %v", newErr)
		}
		creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: seed}
		signInErr := c.SignIn(t.Context(), creds)
		if !errors.Is(signInErr, ErrInvalidCredentials) {
			t.Fatalf("SignIn() error = %v, want %v", signInErr, ErrInvalidCredentials)
		}
		if creds.passCalls.Load() != 0 || creds.totpCalls.Load() != 0 {
			t.Fatalf("unexpected password/totp calls: pass=%d totp=%d", creds.passCalls.Load(), creds.totpCalls.Load())
		}
	})

	t.Run("invalid password on SPA password stage does not read TOTP", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-1", "js-no-auth-sessions-new", `{"state":"s1"}`, `""`, "null")))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/email":
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-2", "js-no-auth-sessions-password", `{"state":"s1"}`, `""`, fmt.Sprintf("%q", userEmail))))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-2b", "js-no-auth-sessions-password", `{"state":"s1"}`, `""`, fmt.Sprintf("%q", userEmail))))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, newErr := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client(), Clock: clk})
		if newErr != nil {
			t.Fatalf("New() error = %v", newErr)
		}
		creds := &stubSecretStore{email: userEmail, password: "wrong-password", totpSeed: seed}
		signInErr := c.SignIn(t.Context(), creds)
		if !errors.Is(signInErr, ErrInvalidCredentials) {
			t.Fatalf("SignIn() error = %v, want %v", signInErr, ErrInvalidCredentials)
		}
		if creds.totpCalls.Load() != 0 {
			t.Fatalf("TOTPSeed calls = %d, want 0", creds.totpCalls.Load())
		}
	})

	t.Run("invalid TOTP on SPA TOTP stage returns ErrInvalidTOTP", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-1", "js-no-auth-sessions-new", `{"state":"s1"}`, `""`, "null")))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/email":
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-2", "js-no-auth-sessions-password", `{"state":"s1"}`, `""`, fmt.Sprintf("%q", userEmail))))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in":
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-3", "js-no-auth-two-factor-auths-totp", `{"state":"s1"}`, `""`, "null")))
			case r.Method == http.MethodPost && r.URL.Path == "/two_factor_auth":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-3b", "js-no-auth-two-factor-auths-totp", `{"state":"s1"}`, `""`, "null")))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c, newErr := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client(), Clock: clk})
		if newErr != nil {
			t.Fatalf("New() error = %v", newErr)
		}
		creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: seed}
		signInErr := c.SignIn(t.Context(), creds)
		if !errors.Is(signInErr, ErrInvalidTOTP) {
			t.Fatalf("SignIn() error = %v, want %v", signInErr, ErrInvalidTOTP)
		}
	})

	t.Run("interactive SPA stages return ErrInteractiveChallenge", func(t *testing.T) {
		for _, stageID := range []string{"js-no-auth-email-otp-show", "js-no-auth-two-factor-auths-sms"} {
			t.Run(stageID, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
						_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-1", "js-no-auth-sessions-new", `{"state":"s1"}`, `""`, "null")))
					case r.Method == http.MethodPost && r.URL.Path == "/sign_in/email":
						_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-2", "js-no-auth-sessions-password", `{"state":"s1"}`, `""`, fmt.Sprintf("%q", userEmail))))
					case r.Method == http.MethodPost && r.URL.Path == "/sign_in":
						_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-chal", stageID, `{"state":"s1"}`, `""`, "null")))
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				c, newErr := New(Config{Endpoints: Endpoints{BaseURL: srv.URL}, HTTPClient: srv.Client(), Clock: clk})
				if newErr != nil {
					t.Fatalf("New() error = %v", newErr)
				}
				creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: seed}
				signInErr := c.SignIn(t.Context(), creds)
				if !errors.Is(signInErr, ErrInteractiveChallenge) {
					t.Fatalf("SignIn() error = %v, want %v", signInErr, ErrInteractiveChallenge)
				}
			})
		}
	})

	t.Run("off-origin redirect during OAuth initiation is rejected without hitting evil origin", func(t *testing.T) {
		var evilCalls atomic.Int32
		evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			evilCalls.Add(1)
		}))
		defer evilSrv.Close()

		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-uninit", "js-no-auth-sessions-new", "{}", `""`, "null")))
		}))
		defer idSrv.Close()

		appSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evilSrv.URL+"/phish", http.StatusFound)
		}))
		defer appSrv.Close()

		c, newErr := New(Config{
			Endpoints: Endpoints{
				BaseURL:   appSrv.URL,
				IDBaseURL: idSrv.URL,
			},
			HTTPClient: newTestTLSClient(appSrv, idSrv, evilSrv),
			Clock:      clk,
		})
		if newErr != nil {
			t.Fatalf("New() error = %v", newErr)
		}
		creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: seed}
		signInErr := c.SignIn(t.Context(), creds)
		if !errors.Is(signInErr, errDisallowedOrigin) {
			t.Fatalf("SignIn() error = %v, want %v", signInErr, errDisallowedOrigin)
		}
		if evilCalls.Load() != 0 {
			t.Fatalf("evil server received %d requests, want 0", evilCalls.Load())
		}
		if creds.emailCalls.Load() != 0 || creds.passCalls.Load() != 0 || creds.totpCalls.Load() != 0 {
			t.Fatalf("credentials accessed despite disallowed OAuth redirect: email=%d pass=%d totp=%d",
				creds.emailCalls.Load(), creds.passCalls.Load(), creds.totpCalls.Load())
		}
	})

	t.Run("TOTP redirect to app dashboard containing aria-invalid and 2fa settings link succeeds", func(t *testing.T) {
		var appSrv *httptest.Server
		idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectURI := appSrv.URL + "/auth/mfid/callback"
			authParamsJSON := fmt.Sprintf(`{"clientId":%q,"redirectUri":%q,"state":%q}`, clientID, redirectURI, oauthState)
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/sign_in":
				if r.URL.Query().Get("client_id") == "" {
					_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-0", "js-no-auth-sessions-new", "{}", `""`, "null")))
					return
				}
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-1", "js-no-auth-sessions-new", authParamsJSON, `""`, "null")))
			case r.Method == http.MethodGet && r.URL.Path == "/oauth/authorize":
				http.Redirect(w, r, "/sign_in?client_id="+clientID, http.StatusFound)
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in/email":
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-2", "js-no-auth-sessions-password", authParamsJSON, `""`, fmt.Sprintf("%q", userEmail))))
			case r.Method == http.MethodPost && r.URL.Path == "/sign_in":
				_, _ = w.Write([]byte(renderMFIDSPAPage("csrf-3", "js-no-auth-two-factor-auths-totp", authParamsJSON, `""`, "null")))
			case r.Method == http.MethodPost && r.URL.Path == "/two_factor_auth":
				http.Redirect(w, r, redirectURI+"?code="+oauthCode, http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		}))
		defer idSrv.Close()

		appSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sign_in":
				http.Redirect(w, r, idSrv.URL+"/oauth/authorize?client_id="+clientID, http.StatusFound)
			case "/auth/mfid/callback":
				http.SetCookie(w, &http.Cookie{
					Name:     "_mf_session",
					Value:    "app-session-after-totp",
					Path:     "/",
					HttpOnly: true,
					Secure:   true,
				})
				http.Redirect(w, r, "/", http.StatusFound)
			case "/":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body><div class="invalid-feedback" aria-invalid="false">Dashboard</div><a href="/settings/two_factor">2FA</a></body></html>`))
			case "/accounts":
				sessCookie, cErr := r.Cookie("_mf_session")
				if cErr != nil || sessCookie.Value != "app-session-after-totp" {
					http.Redirect(w, r, "/sign_in", http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body><a href="/accounts/refresh_all">Refresh</a><a href="/settings/two_factor">Two-Factor Auth</a><input aria-invalid="false"></body></html>`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer appSrv.Close()

		c, newErr := New(Config{
			Endpoints: Endpoints{
				BaseURL:   appSrv.URL,
				IDBaseURL: idSrv.URL,
			},
			HTTPClient: newTestTLSClient(appSrv, idSrv),
			Clock:      clk,
		})
		if newErr != nil {
			t.Fatalf("New() error = %v", newErr)
		}

		creds := &stubSecretStore{email: userEmail, password: userPassword, totpSeed: seed}
		if signInErr := c.SignIn(t.Context(), creds); signInErr != nil {
			t.Fatalf("SignIn() error = %v, want nil", signInErr)
		}
	})
}
