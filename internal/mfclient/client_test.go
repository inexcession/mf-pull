package mfclient

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	email     string
	password  string
	totpSeed  string
	emailErr  error
	passErr   error
	seedErr   error
	totpCalls atomic.Int32
}

func (s *stubSecretStore) Email(_ context.Context) (string, error) {
	if s.emailErr != nil {
		return "", s.emailErr
	}
	return s.email, nil
}

func (s *stubSecretStore) Password(_ context.Context) (string, error) {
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
			case "/accounts/refresh_all":
				if r.Method != http.MethodPost {
					t.Fatalf("method = %s, want POST", r.Method)
				}
				if r.Header.Get("Accept") != "application/json" {
					t.Fatalf("Accept = %q, want application/json", r.Header.Get("Accept"))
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
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/sign_in", http.StatusFound)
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
