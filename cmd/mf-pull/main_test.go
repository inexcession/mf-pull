package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"mf-pull/internal/clock"
	"mf-pull/internal/mfclient"
	"mf-pull/internal/runner"
	"mf-pull/internal/state"
	"mf-pull/internal/totp"
)

const (
	testEmail    = "cli-test@example.com"
	testPassword = "cli-super-secret-password-1234"
	testTOTPSeed = "JBSWY3DPEHPK3PXP"
	testCookie   = "mf-session-secret-cookie-value-9876"
)

type fakeMFServer struct {
	server       *httptest.Server
	expectedTOTP string
	rejectCreds  bool
	refreshCalls atomic.Int32
	signInCalls  atomic.Int32
	webhookCalls atomic.Int32
}

func newFakeMFServer(t *testing.T, expectedTOTP string, rejectCreds bool) *fakeMFServer {
	t.Helper()

	f := &fakeMFServer{
		expectedTOTP: expectedTOTP,
		rejectCreds:  rejectCreds,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /accounts", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("mf_session")
		if err != nil || c.Value != testCookie {
			http.Redirect(w, r, "/sign_in", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="csrf-acct-1"></head><body data-mf-authenticated="true"><div id="accounts_summary">OK</div></body></html>`))
	})

	mux.HandleFunc("GET /sign_in", func(w http.ResponseWriter, _ *http.Request) {
		f.signInCalls.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body data-mf-page="sign_in">
			<form action="/sign_in/password" method="post">
				<input type="hidden" name="authenticity_token" value="csrf-login-1">
				<input type="email" name="mfid_user[email]">
				<input type="password" name="mfid_user[password]">
			</form>
		</body></html>`))
	})

	mux.HandleFunc("POST /sign_in/password", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if f.rejectCreds ||
			r.FormValue("mfid_user[email]") != testEmail ||
			r.FormValue("mfid_user[password]") != testPassword {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<html><body data-mf-page="sign_in"><div data-mf-error="true">Invalid credentials</div></body></html>`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body data-mf-page="totp">
			<form action="/sign_in/totp" method="post">
				<input type="hidden" name="authenticity_token" value="csrf-totp-1">
				<input type="text" name="otp_attempt">
			</form>
		</body></html>`))
	})

	mux.HandleFunc("POST /sign_in/totp", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.FormValue("otp_attempt") != f.expectedTOTP {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<html><body data-mf-page="totp"><div data-mf-error="true">Invalid TOTP</div></body></html>`))
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "mf_session",
			Value:    testCookie,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
		})
		http.Redirect(w, r, "/accounts", http.StatusFound)
	})

	mux.HandleFunc("POST /accounts/refresh_all", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("mf_session")
		if err != nil || c.Value != testCookie {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-CSRF-Token") == "" {
			http.Error(w, "missing csrf", http.StatusForbidden)
			return
		}
		f.refreshCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"queued","accounts_updating":true}`))
	})

	mux.HandleFunc("POST /webhook", func(w http.ResponseWriter, _ *http.Request) {
		f.webhookCalls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})

	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func TestStatusEmptyAndPopulated(t *testing.T) {
	isolateOperatorEnv(t)

	fixedTime := time.Date(2026, 5, 10, 14, 0, 0, 0, time.UTC) // 2026-05-10 23:00 JST
	clk := clock.NewFixed(fixedTime)

	t.Run("empty state directory", func(t *testing.T) {
		stateDir := t.TempDir()
		var stdout, stderr bytes.Buffer

		code := runWithOptions(t.Context(), []string{"status", "-state-dir", stateDir}, runOptions{
			stdout: &stdout,
			stderr: &stderr,
			clock:  clk,
		})
		if code != exitSuccess {
			t.Fatalf("status exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}

		var got statusOutput
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("decode status output: %v; output=%s", err, stdout.String())
		}
		if got.TokyoDate != "2026-05-10" {
			t.Errorf("tokyo_date = %q, want %q", got.TokyoDate, "2026-05-10")
		}
		if got.RefreshRecord != nil {
			t.Errorf("refresh_record = %+v, want nil", got.RefreshRecord)
		}
		if got.AlertState.Active {
			t.Errorf("alert_state.active = true, want false")
		}
	})

	t.Run("populated state directory hides cookies and secrets", func(t *testing.T) {
		stateDir := t.TempDir()
		store := state.NewStore(stateDir)

		t.Setenv("MF_EMAIL", testEmail)
		t.Setenv("MF_PASSWORD", testPassword)
		t.Setenv("MF_TOTP_SEED", testTOTPSeed)

		ackAt := fixedTime.Add(5 * time.Second)
		if err := store.SaveRefreshRecord(state.RefreshRecord{
			TokyoDate:      "2026-05-10",
			Status:         state.StatusAcknowledged,
			AttemptedAt:    fixedTime,
			AcknowledgedAt: &ackAt,
			AckSummary:     "queued",
		}); err != nil {
			t.Fatalf("SaveRefreshRecord: %v", err)
		}
		if err := store.SaveAlertState(state.AlertState{
			Active:          true,
			Key:             "auth_failed",
			FirstAlertAt:    fixedTime,
			LastAlertAt:     fixedTime,
			SuppressedCount: 2,
		}); err != nil {
			t.Fatalf("SaveAlertState: %v", err)
		}
		if err := store.Cookies().Save([]state.StoredCookie{
			{Name: "mf_session", Value: testCookie, Domain: "moneyforward.com", Path: "/"},
		}); err != nil {
			t.Fatalf("Cookies().Save: %v", err)
		}

		var stdout, stderr bytes.Buffer
		code := runWithOptions(t.Context(), []string{"status", "-state-dir", stateDir}, runOptions{
			stdout: &stdout,
			stderr: &stderr,
			clock:  clk,
		})
		if code != exitSuccess {
			t.Fatalf("status exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}

		var got statusOutput
		if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
			t.Fatalf("decode status output: %v", err)
		}
		if got.TokyoDate != "2026-05-10" {
			t.Errorf("tokyo_date = %q, want %q", got.TokyoDate, "2026-05-10")
		}
		if got.RefreshRecord == nil || got.RefreshRecord.Status != state.StatusAcknowledged {
			t.Fatalf("refresh_record = %+v, want acknowledged", got.RefreshRecord)
		}
		if got.RefreshRecord.AckSummary != "queued" {
			t.Errorf("ack_summary = %q, want %q", got.RefreshRecord.AckSummary, "queued")
		}
		if !got.AlertState.Active || got.AlertState.Key != "auth_failed" || got.AlertState.SuppressedCount != 2 {
			t.Errorf("alert_state = %+v, unexpected values", got.AlertState)
		}

		combined := stdout.String() + stderr.String()
		for _, secret := range []string{testCookie, testPassword, testTOTPSeed, "mf_session"} {
			if strings.Contains(combined, secret) {
				t.Errorf("status output unexpectedly contained sensitive string %q", secret)
			}
		}
	})
}

func TestImportSession(t *testing.T) {
	isolateOperatorEnv(t)

	wantCookies := []state.StoredCookie{
		{
			Name:     "mf_session",
			Value:    testCookie,
			Path:     "/",
			Domain:   "moneyforward.com",
			Secure:   true,
			HttpOnly: true,
		},
	}
	validJSON, err := json.Marshal(wantCookies)
	if err != nil {
		t.Fatalf("marshal cookies: %v", err)
	}

	t.Run("from file", func(t *testing.T) {
		stateDir := t.TempDir()
		importPath := filepath.Join(t.TempDir(), "input.json")
		if writeErr := os.WriteFile(importPath, validJSON, 0o600); writeErr != nil {
			t.Fatalf("write input file: %v", writeErr)
		}

		var stdout, stderr bytes.Buffer
		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir, "-file", importPath},
			strings.NewReader(""),
			&stdout,
			&stderr,
		)
		if code != exitSuccess {
			t.Fatalf("import-session exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}

		cookiePath := filepath.Join(stateDir, "cookies.json")
		info, statErr := os.Stat(cookiePath)
		if statErr != nil {
			t.Fatalf("stat cookies.json: %v", statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("cookies.json mode = %04o, want 0600", info.Mode().Perm())
		}

		loaded, loadErr := state.NewStore(stateDir).Cookies().Load()
		if loadErr != nil {
			t.Fatalf("Cookies().Load: %v", loadErr)
		}
		if !slices.Equal(loaded, wantCookies) {
			t.Errorf("loaded cookies mismatch: got %d, want %d", len(loaded), len(wantCookies))
		}
		if strings.Contains(stdout.String()+stderr.String(), testCookie) {
			t.Errorf("output unexpectedly contained cookie value")
		}
	})

	t.Run("from stdin", func(t *testing.T) {
		stateDir := t.TempDir()
		var stdout, stderr bytes.Buffer

		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir, "-file", "-"},
			bytes.NewReader(validJSON),
			&stdout,
			&stderr,
		)
		if code != exitSuccess {
			t.Fatalf("import-session stdin exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}

		cookiePath := filepath.Join(stateDir, "cookies.json")
		info, statErr := os.Stat(cookiePath)
		if statErr != nil {
			t.Fatalf("stat cookies.json: %v", statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("cookies.json mode = %04o, want 0600", info.Mode().Perm())
		}

		loaded, loadErr := state.NewStore(stateDir).Cookies().Load()
		if loadErr != nil {
			t.Fatalf("Cookies().Load: %v", loadErr)
		}
		if !slices.Equal(loaded, wantCookies) {
			t.Errorf("loaded cookies mismatch: got %d, want %d", len(loaded), len(wantCookies))
		}
	})

	t.Run("invalid JSON returns exit code 1", func(t *testing.T) {
		stateDir := t.TempDir()
		var stdout, stderr bytes.Buffer

		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir},
			strings.NewReader("{not valid json"),
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Fatalf("import-session invalid JSON exit code = %d, want %d", code, exitRuntime)
		}
		if _, statErr := os.Stat(filepath.Join(stateDir, "cookies.json")); !os.IsNotExist(statErr) {
			t.Errorf("cookies.json should not be created on invalid JSON")
		}
	})

	t.Run("empty cookie name returns exit code 1", func(t *testing.T) {
		stateDir := t.TempDir()
		var stdout, stderr bytes.Buffer

		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir},
			strings.NewReader(`[{"name":"","value":"abc"}]`),
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Fatalf("import-session empty cookie name exit code = %d, want %d", code, exitRuntime)
		}
	})

	t.Run("oversized regular file returns exit code 1 without modifying cookies.json", func(t *testing.T) {
		stateDir := t.TempDir()
		origCookies := []state.StoredCookie{
			{Name: "mf_session", Value: "keep-existing-cookie", Path: "/", Domain: "moneyforward.com"},
		}
		store := state.NewStore(stateDir)
		if saveErr := store.Cookies().Save(origCookies); saveErr != nil {
			t.Fatalf("Cookies().Save: %v", saveErr)
		}

		oversizedPath := filepath.Join(t.TempDir(), "oversized.json")
		f, createErr := os.Create(oversizedPath)
		if createErr != nil {
			t.Fatalf("os.Create: %v", createErr)
		}
		if truncErr := f.Truncate(maxImportBytes + 1); truncErr != nil {
			_ = f.Close()
			t.Fatalf("Truncate: %v", truncErr)
		}
		_ = f.Close()

		var stdout, stderr bytes.Buffer
		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir, "-file", oversizedPath},
			strings.NewReader(""),
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Fatalf("import-session oversized file exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
		if !strings.Contains(stderr.String(), "exceeds maximum allowed size") {
			t.Errorf("expected size-exceeded error in stderr, got: %s", stderr.String())
		}

		loaded, loadErr := store.Cookies().Load()
		if loadErr != nil {
			t.Fatalf("Cookies().Load: %v", loadErr)
		}
		if !slices.Equal(loaded, origCookies) {
			t.Fatalf("cookies.json changed on oversized import: got %+v, want %+v", loaded, origCookies)
		}
	})

	t.Run("named pipe with no writer rejects promptly without blocking", func(t *testing.T) {
		stateDir := t.TempDir()
		fifoPath := filepath.Join(t.TempDir(), "cookies.fifo")
		if mkErr := syscall.Mkfifo(fifoPath, 0o600); mkErr != nil {
			t.Fatalf("Mkfifo: %v", mkErr)
		}

		var stdout, stderr bytes.Buffer
		start := time.Now()
		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir, "-timeout", "250ms", "-file", fifoPath},
			strings.NewReader(""),
			&stdout,
			&stderr,
		)
		elapsed := time.Since(start)
		if code != exitRuntime {
			t.Fatalf("import-session fifo exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("import-session fifo took %v, expected < 200ms without blocking", elapsed)
		}
		if _, statErr := os.Stat(filepath.Join(stateDir, "cookies.json")); !os.IsNotExist(statErr) {
			t.Errorf("cookies.json should not be created when importing fifo")
		}
	})

	t.Run("directory passed to -file returns exit code 1 promptly", func(t *testing.T) {
		stateDir := t.TempDir()
		dirPath := t.TempDir()

		var stdout, stderr bytes.Buffer
		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir, "-file", dirPath},
			strings.NewReader(""),
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Fatalf("import-session directory exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
		if _, statErr := os.Stat(filepath.Join(stateDir, "cookies.json")); !os.IsNotExist(statErr) {
			t.Errorf("cookies.json should not be created when importing directory")
		}
	})

	t.Run("browser export normalizes metadata and enforces hostOnly in mfclient", func(t *testing.T) {
		stateDir := t.TempDir()
		futureExp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
		browserJSON := `[
			{
				"name": "mf_session",
				"value": "` + testCookie + `",
				"domain": "app.example.test",
				"path": "/",
				"hostOnly": true,
				"httpOnly": true,
				"secure": true,
				"sameSite": "lax",
				"expirationDate": 1893553445,
				"session": false,
				"storeId": "0",
				"id": 1,
				"firstPartyDomain": "",
				"partitionKey": null
			}
		]`

		var stdout, stderr bytes.Buffer
		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir},
			strings.NewReader(browserJSON),
			&stdout,
			&stderr,
		)
		if code != exitSuccess {
			t.Fatalf("import-session browser export exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}
		if strings.Contains(stdout.String()+stderr.String(), testCookie) {
			t.Fatalf("output unexpectedly leaked cookie value")
		}

		rawSaved, readErr := os.ReadFile(filepath.Join(stateDir, "cookies.json"))
		if readErr != nil {
			t.Fatalf("read saved cookies.json: %v", readErr)
		}
		var savedMaps []map[string]any
		if decErr := json.Unmarshal(rawSaved, &savedMaps); decErr != nil {
			t.Fatalf("unmarshal saved cookies.json map: %v", decErr)
		}
		if len(savedMaps) != 1 {
			t.Fatalf("saved cookies len = %d, want 1", len(savedMaps))
		}
		if savedMaps[0]["host_only"] != true ||
			savedMaps[0]["http_only"] != true ||
			savedMaps[0]["same_site"] != float64(http.SameSiteLaxMode) ||
			savedMaps[0]["expires"] != futureExp.Format(time.RFC3339) {
			t.Fatalf("saved cookies.json unexpected fields: %+v", savedMaps[0])
		}

		loaded, loadErr := state.NewStore(stateDir).Cookies().Load()
		if loadErr != nil {
			t.Fatalf("Cookies().Load: %v", loadErr)
		}
		if len(loaded) != 1 || !loaded[0].HostOnly || !loaded[0].HttpOnly || loaded[0].SameSite != http.SameSiteLaxMode || !loaded[0].Expires.Equal(futureExp) {
			t.Fatalf("loaded cookies = %+v, unexpected normalized fields", loaded)
		}

		var gotAppCookies, gotSubCookies []*http.Cookie
		rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			switch req.URL.Hostname() {
			case "app.example.test":
				gotAppCookies = req.Cookies()
			case "sub.app.example.test":
				gotSubCookies = req.Cookies()
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`<html><body data-mf-authenticated="true"></body></html>`)),
				Request:    req,
			}, nil
		})

		clk := clock.NewFixed(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
		appClient, clientErr := mfclient.New(mfclient.Config{
			Endpoints:      mfclient.Endpoints{BaseURL: "https://app.example.test"},
			HTTPClient:     &http.Client{Transport: rt},
			Clock:          clk,
			InitialCookies: loaded,
		})
		if clientErr != nil {
			t.Fatalf("mfclient.New(app): %v", clientErr)
		}
		if verifyErr := appClient.CheckSession(t.Context()); verifyErr != nil {
			t.Fatalf("CheckSession(app): %v", verifyErr)
		}
		if len(gotAppCookies) != 1 || gotAppCookies[0].Name != "mf_session" || gotAppCookies[0].Value != testCookie {
			t.Fatalf("app.example.test received cookies = %+v, want mf_session", gotAppCookies)
		}

		subClient, subErr := mfclient.New(mfclient.Config{
			Endpoints:      mfclient.Endpoints{BaseURL: "https://sub.app.example.test"},
			HTTPClient:     &http.Client{Transport: rt},
			Clock:          clk,
			InitialCookies: loaded,
		})
		if subErr != nil {
			t.Fatalf("mfclient.New(sub): %v", subErr)
		}
		if verifyErr := subClient.CheckSession(t.Context()); verifyErr != nil {
			t.Fatalf("CheckSession(sub): %v", verifyErr)
		}
		if len(gotSubCookies) != 0 {
			t.Fatalf("sub.app.example.test unexpectedly received cookies = %+v for hostOnly cookie", gotSubCookies)
		}
	})

	t.Run("browser export with past expirationDate persists expired timestamp and filters in mfclient", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			expJSON string
			wantExp time.Time
		}{
			{
				name:    "past unix seconds",
				expJSON: "1700000000",
				wantExp: time.Unix(1700000000, 0).UTC(),
			},
			{
				name:    "unix epoch zero",
				expJSON: "0",
				wantExp: time.Unix(0, 0).UTC(),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stateDir := t.TempDir()
				payload := `[{"name":"expired_cookie","value":"stale-val","domain":"app.example.test","path":"/","expirationDate":` + tc.expJSON + `}]`

				var stdout, stderr bytes.Buffer
				code := runWithIO(
					t.Context(),
					[]string{"import-session", "-state-dir", stateDir},
					strings.NewReader(payload),
					&stdout,
					&stderr,
				)
				if code != exitSuccess {
					t.Fatalf("import-session exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
				}

				loaded, loadErr := state.NewStore(stateDir).Cookies().Load()
				if loadErr != nil {
					t.Fatalf("Cookies().Load: %v", loadErr)
				}
				if len(loaded) != 1 || loaded[0].Expires.IsZero() || !loaded[0].Expires.Equal(tc.wantExp) {
					t.Fatalf("loaded cookies = %+v, want non-zero Expires=%v", loaded, tc.wantExp)
				}

				client, clientErr := mfclient.New(mfclient.Config{
					Endpoints:      mfclient.Endpoints{BaseURL: "https://app.example.test"},
					Clock:          clock.NewFixed(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)),
					InitialCookies: loaded,
				})
				if clientErr != nil {
					t.Fatalf("mfclient.New: %v", clientErr)
				}
				if active := client.ExportCookies(); len(active) != 0 {
					t.Fatalf("ExportCookies() = %+v, want 0 active cookies", active)
				}
			})
		}
	})

	t.Run("native StoredCookie JSON with metadata roundtrips identically", func(t *testing.T) {
		stateDir := t.TempDir()
		nativeCookies := []state.StoredCookie{
			{
				Name:     "mf_session",
				Value:    testCookie,
				Path:     "/accounts",
				Domain:   "moneyforward.com",
				HostOnly: true,
				Expires:  time.Date(2030, 5, 6, 7, 8, 9, 0, time.UTC),
				Secure:   true,
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			},
		}
		nativeJSON, marshalErr := json.Marshal(nativeCookies)
		if marshalErr != nil {
			t.Fatalf("marshal native cookies: %v", marshalErr)
		}

		var stdout, stderr bytes.Buffer
		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir},
			bytes.NewReader(nativeJSON),
			&stdout,
			&stderr,
		)
		if code != exitSuccess {
			t.Fatalf("import-session native JSON exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}

		loaded, loadErr := state.NewStore(stateDir).Cookies().Load()
		if loadErr != nil {
			t.Fatalf("Cookies().Load: %v", loadErr)
		}
		if !slices.Equal(loaded, nativeCookies) {
			t.Fatalf("loaded native cookies = %+v, want %+v", loaded, nativeCookies)
		}
	})

	t.Run("rejected imports return exit code 1 and leave cookies.json intact", func(t *testing.T) {
		cases := []struct {
			name    string
			payload string
		}{
			{
				name:    "non-array null",
				payload: `null`,
			},
			{
				name:    "non-array object",
				payload: `{"name":"mf_session","value":"secret"}`,
			},
			{
				name:    "invalid expirationDate string",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-1","expirationDate":"1800000000"}]`,
			},
			{
				name:    "out of range expirationDate",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-2","expirationDate":1e20}]`,
			},
			{
				name:    "conflicting host_only and hostOnly",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-3","host_only":true,"hostOnly":false}]`,
			},
			{
				name:    "conflicting http_only and httpOnly",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-4","http_only":false,"httpOnly":true}]`,
			},
			{
				name:    "conflicting same_site and sameSite",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-5","same_site":2,"sameSite":"strict"}]`,
			},
			{
				name:    "unrecognized sameSite",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-6","sameSite":"bogus-value"}]`,
			},
			{
				name:    "unsupported field expiresAt",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-7","expiresAt":1800000000}]`,
			},
			{
				name:    "conflicting session true and expirationDate",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-8","session":true,"expirationDate":1800000000}]`,
			},
			{
				name:    "conflicting expires and expirationDate",
				payload: `[{"name":"mf_session","value":"secret-cookie-val-9","expires":"2030-01-01T00:00:00Z","expirationDate":1800000000}]`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				stateDir := t.TempDir()
				origCookies := []state.StoredCookie{
					{Name: "mf_session", Value: "keep-existing-cookie", Path: "/", Domain: "moneyforward.com"},
				}
				store := state.NewStore(stateDir)
				if saveErr := store.Cookies().Save(origCookies); saveErr != nil {
					t.Fatalf("Cookies().Save: %v", saveErr)
				}

				var stdout, stderr bytes.Buffer
				code := runWithIO(
					t.Context(),
					[]string{"import-session", "-state-dir", stateDir},
					strings.NewReader(tc.payload),
					&stdout,
					&stderr,
				)
				if code != exitRuntime {
					t.Fatalf("import-session %s exit code = %d, want %d; stderr=%s", tc.name, code, exitRuntime, stderr.String())
				}

				combined := stdout.String() + stderr.String()
				if strings.Contains(combined, "secret-cookie-val") || strings.Contains(combined, "bogus-value") {
					t.Fatalf("rejected import leaked cookie field value in output: %s", combined)
				}

				loaded, loadErr := store.Cookies().Load()
				if loadErr != nil {
					t.Fatalf("Cookies().Load: %v", loadErr)
				}
				if !slices.Equal(loaded, origCookies) {
					t.Fatalf("cookies.json modified after rejected import: got %+v, want %+v", loaded, origCookies)
				}
			})
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestCheckLoginAndRefreshTLSServer(t *testing.T) {
	isolateOperatorEnv(t)

	fixedTime := time.Date(2026, 6, 1, 13, 30, 0, 0, time.UTC) // 2026-06-01 22:30 JST
	clk := clock.NewFixed(fixedTime)
	expectedTOTP, err := totp.Generate(testTOTPSeed, fixedTime)
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}

	t.Run("check-login succeeds and does not submit refresh", func(t *testing.T) {
		isolateOperatorEnv(t)
		srv := newFakeMFServer(t, expectedTOTP, false)
		stateDir := t.TempDir()

		t.Setenv("MF_EMAIL", testEmail)
		t.Setenv("MF_PASSWORD", testPassword)
		t.Setenv("MF_TOTP_SEED", testTOTPSeed)

		var stdout, stderr bytes.Buffer
		code := runWithOptions(
			t.Context(),
			[]string{
				"check-login",
				"-state-dir", stateDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout,
				stderr:     &stderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if code != exitSuccess {
			t.Fatalf("check-login exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}
		if srv.signInCalls.Load() != 1 {
			t.Errorf("signInCalls = %d, want 1", srv.signInCalls.Load())
		}
		if srv.refreshCalls.Load() != 0 {
			t.Errorf("refreshCalls = %d, want 0", srv.refreshCalls.Load())
		}

		loaded, loadErr := state.NewStore(stateDir).Cookies().Load()
		if loadErr != nil {
			t.Fatalf("Cookies().Load: %v", loadErr)
		}
		if len(loaded) == 0 {
			t.Fatalf("expected persisted session cookies after check-login")
		}
	})

	t.Run("refresh succeeds then skips same-day duplicate", func(t *testing.T) {
		isolateOperatorEnv(t)
		srv := newFakeMFServer(t, expectedTOTP, false)
		stateDir := t.TempDir()

		t.Setenv("MF_EMAIL", testEmail)
		t.Setenv("MF_PASSWORD", testPassword)
		t.Setenv("MF_TOTP_SEED", testTOTPSeed)

		// First run via default subcommand (args start with '-')
		var stdout1, stderr1 bytes.Buffer
		code1 := runWithOptions(
			t.Context(),
			[]string{
				"-state-dir", stateDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout1,
				stderr:     &stderr1,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if code1 != exitSuccess {
			t.Fatalf("first refresh exit code = %d, want %d; stderr=%s", code1, exitSuccess, stderr1.String())
		}

		var out1 refreshOutput
		if decErr := json.Unmarshal(stdout1.Bytes(), &out1); decErr != nil {
			t.Fatalf("decode refresh output: %v; output=%s", decErr, stdout1.String())
		}
		if out1.TokyoDate != "2026-06-01" {
			t.Errorf("tokyo_date = %q, want %q", out1.TokyoDate, "2026-06-01")
		}
		if out1.Outcome != runner.OutcomeAcknowledged {
			t.Errorf("outcome = %q, want %q", out1.Outcome, runner.OutcomeAcknowledged)
		}
		if !out1.Reauthenticated {
			t.Errorf("reauthenticated = false, want true")
		}
		if out1.AckSummary != "queued" {
			t.Errorf("ack_summary = %q, want %q", out1.AckSummary, "queued")
		}
		if srv.refreshCalls.Load() != 1 {
			t.Errorf("refreshCalls after first run = %d, want 1", srv.refreshCalls.Load())
		}

		// Second run on the same Tokyo date should skip without HTTP refresh.
		var stdout2, stderr2 bytes.Buffer
		code2 := runWithOptions(
			t.Context(),
			[]string{
				"refresh",
				"-state-dir", stateDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout2,
				stderr:     &stderr2,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if code2 != exitSuccess {
			t.Fatalf("second refresh exit code = %d, want %d; stderr=%s", code2, exitSuccess, stderr2.String())
		}

		var out2 refreshOutput
		if decErr := json.Unmarshal(stdout2.Bytes(), &out2); decErr != nil {
			t.Fatalf("decode second refresh output: %v", decErr)
		}
		if out2.Outcome != runner.OutcomeSkippedAlreadyAcknowledged {
			t.Errorf("second outcome = %q, want %q", out2.Outcome, runner.OutcomeSkippedAlreadyAcknowledged)
		}
		if srv.refreshCalls.Load() != 1 {
			t.Errorf("refreshCalls after duplicate run = %d, want 1", srv.refreshCalls.Load())
		}
	})

	t.Run("rejected credentials returns exit code 1 and scrubs secrets", func(t *testing.T) {
		isolateOperatorEnv(t)
		srv := newFakeMFServer(t, expectedTOTP, true)
		stateDir := t.TempDir()
		secretsDir := t.TempDir()

		if err := os.WriteFile(filepath.Join(secretsDir, "email"), []byte(testEmail), 0o600); err != nil {
			t.Fatalf("write email secret: %v", err)
		}
		if err := os.WriteFile(filepath.Join(secretsDir, "password"), []byte(testPassword), 0o600); err != nil {
			t.Fatalf("write password secret: %v", err)
		}
		if err := os.WriteFile(filepath.Join(secretsDir, "totp_seed"), []byte(testTOTPSeed), 0o600); err != nil {
			t.Fatalf("write totp_seed secret: %v", err)
		}

		var stdout, stderr bytes.Buffer
		code := runWithOptions(
			t.Context(),
			[]string{
				"refresh",
				"-state-dir", stateDir,
				"-secrets-dir", secretsDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", srv.server.URL + "/webhook",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout,
				stderr:     &stderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if code != exitRuntime {
			t.Fatalf("refresh rejected creds exit code = %d, want %d", code, exitRuntime)
		}
		if srv.webhookCalls.Load() != 1 {
			t.Errorf("webhookCalls = %d, want 1", srv.webhookCalls.Load())
		}
		if srv.refreshCalls.Load() != 0 {
			t.Errorf("refreshCalls = %d, want 0", srv.refreshCalls.Load())
		}

		combined := stdout.String() + stderr.String()
		for _, secret := range []string{testPassword, testTOTPSeed} {
			if strings.Contains(combined, secret) {
				t.Errorf("logs/output unexpectedly contained secret")
			}
		}

		// check-login should also return exit code 1 when credentials are rejected.
		stdout.Reset()
		stderr.Reset()
		checkCode := runWithOptions(
			t.Context(),
			[]string{
				"check-login",
				"-state-dir", stateDir,
				"-secrets-dir", secretsDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout,
				stderr:     &stderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if checkCode != exitRuntime {
			t.Fatalf("check-login rejected creds exit code = %d, want %d", checkCode, exitRuntime)
		}
	})
}

func TestRefreshWebhookRedactsTokensFromFailureLogs(t *testing.T) {
	isolateOperatorEnv(t)

	fixedTime := time.Date(2026, 6, 1, 13, 30, 0, 0, time.UTC)
	clk := clock.NewFixed(fixedTime)
	expectedTOTP, err := totp.Generate(testTOTPSeed, fixedTime)
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}

	writeCreds := func(t *testing.T) string {
		t.Helper()
		secretsDir := t.TempDir()
		if writeErr := os.WriteFile(filepath.Join(secretsDir, "email"), []byte(testEmail), 0o600); writeErr != nil {
			t.Fatalf("write email secret: %v", writeErr)
		}
		if writeErr := os.WriteFile(filepath.Join(secretsDir, "password"), []byte(testPassword), 0o600); writeErr != nil {
			t.Fatalf("write password secret: %v", writeErr)
		}
		if writeErr := os.WriteFile(filepath.Join(secretsDir, "totp_seed"), []byte(testTOTPSeed), 0o600); writeErr != nil {
			t.Fatalf("write totp_seed secret: %v", writeErr)
		}
		return secretsDir
	}

	t.Run("malformed webhook URL", func(t *testing.T) {
		isolateOperatorEnv(t)
		srv := newFakeMFServer(t, expectedTOTP, true)
		stateDir := t.TempDir()
		secretsDir := writeCreds(t)

		const dummyToken = "DUMMY-CLI-BUILD-TOKEN-111"
		var stdout, stderr bytes.Buffer
		code := runWithOptions(
			t.Context(),
			[]string{
				"refresh",
				"-state-dir", stateDir,
				"-secrets-dir", secretsDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "https://hooks.example.com/services/" + dummyToken + "\n",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout,
				stderr:     &stderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if code != exitRuntime {
			t.Fatalf("exit code = %d, want %d", code, exitRuntime)
		}
		combined := stdout.String() + stderr.String()
		if !strings.Contains(combined, "send alert failed") || !strings.Contains(combined, "invalid control character") {
			t.Fatalf("expected alert failure diagnostic in output, got: %s", combined)
		}
		for _, secret := range []string{dummyToken, testPassword, testTOTPSeed} {
			if strings.Contains(combined, secret) {
				t.Fatalf("output leaked secret %q: %s", secret, combined)
			}
		}
	})

	t.Run("unreachable webhook URL", func(t *testing.T) {
		isolateOperatorEnv(t)
		srv := newFakeMFServer(t, expectedTOTP, true)
		stateDir := t.TempDir()
		secretsDir := writeCreds(t)

		var lc net.ListenConfig
		ln, listenErr := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatalf("net.Listen: %v", listenErr)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		const dummyPathToken = "DUMMY-CLI-DELIV-TOKEN-222"
		const dummyQueryToken = "DUMMY-CLI-QUERY-333"
		var stdout, stderr bytes.Buffer
		code := runWithOptions(
			t.Context(),
			[]string{
				"refresh",
				"-state-dir", stateDir,
				"-secrets-dir", secretsDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "https://" + addr + "/hooks/" + dummyPathToken + "?token=" + dummyQueryToken,
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout,
				stderr:     &stderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if code != exitRuntime {
			t.Fatalf("exit code = %d, want %d", code, exitRuntime)
		}
		combined := stdout.String() + stderr.String()
		if !strings.Contains(combined, "send alert failed") || !strings.Contains(strings.ToLower(combined), "connection refused") {
			t.Fatalf("expected alert delivery failure diagnostic in output, got: %s", combined)
		}
		for _, secret := range []string{dummyPathToken, dummyQueryToken, testPassword, testTOTPSeed} {
			if strings.Contains(combined, secret) {
				t.Fatalf("output leaked secret %q: %s", secret, combined)
			}
		}
	})
}

func TestCLIUsageAndFlagErrors(t *testing.T) {
	isolateOperatorEnv(t)

	cases := []struct {
		name string
		args []string
	}{
		{name: "unknown subcommand", args: []string{"unknown-subcommand"}},
		{name: "invalid flag on default subcommand", args: []string{"-nonexistent-flag"}},
		{name: "invalid flag on status", args: []string{"status", "-nonexistent-flag"}},
		{name: "unexpected positional arg", args: []string{"status", "extra-arg"}},
		{name: "non-positive timeout", args: []string{"status", "-timeout", "0s"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), tc.args, &stdout, &stderr)
			if code != exitUsage {
				t.Errorf("run(%v) exit code = %d, want %d; stderr=%s", tc.args, code, exitUsage, stderr.String())
			}
			if stderr.Len() == 0 {
				t.Errorf("expected usage/error output on stderr for %v", tc.args)
			}
		})
	}
}

func unsetEnvForTest(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("Unsetenv(%s): %v", k, err)
		}
	}
}

func isolateOperatorEnv(t *testing.T) {
	t.Helper()
	unsetEnvForTest(
		t,
		"MF_ENV_FILE",
		"MF_STATE_DIR",
		"MF_SECRETS_DIR",
		"MF_BASE_URL",
		"MF_ID_BASE_URL",
		"MF_ALERT_WEBHOOK_URL",
		"MF_EMAIL",
		"MF_PASSWORD",
		"MF_TOTP_SEED",
	)
}

func TestEnvFileLoading(t *testing.T) {
	isolateOperatorEnv(t)

	fixedTime := time.Date(2026, 6, 2, 13, 30, 0, 0, time.UTC)
	clk := clock.NewFixed(fixedTime)
	expectedTOTP, err := totp.Generate(testTOTPSeed, fixedTime)
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}

	envKeys := []string{
		"MF_ENV_FILE",
		"MF_STATE_DIR",
		"MF_SECRETS_DIR",
		"MF_BASE_URL",
		"MF_ID_BASE_URL",
		"MF_ALERT_WEBHOOK_URL",
		"MF_EMAIL",
		"MF_PASSWORD",
		"MF_TOTP_SEED",
	}

	t.Run("explicit env-file loads credentials and state-dir", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		srv := newFakeMFServer(t, expectedTOTP, false)
		stateDir := filepath.Join(t.TempDir(), "env-state")
		envPath := filepath.Join(t.TempDir(), "mf.env")
		content := strings.Join([]string{
			"MF_EMAIL=" + testEmail,
			"MF_PASSWORD=" + testPassword,
			"MF_TOTP_SEED=" + testTOTPSeed,
			"MF_STATE_DIR=" + stateDir,
		}, "\n") + "\n"
		if writeErr := os.WriteFile(envPath, []byte(content), 0o600); writeErr != nil {
			t.Fatalf("write env file: %v", writeErr)
		}

		var stdout, stderr bytes.Buffer
		code := runWithOptions(
			t.Context(),
			[]string{
				"refresh",
				"-env-file", envPath,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout,
				stderr:     &stderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if code != exitSuccess {
			t.Fatalf("refresh with -env-file exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}
		if srv.refreshCalls.Load() != 1 {
			t.Errorf("refreshCalls = %d, want 1", srv.refreshCalls.Load())
		}
		if strings.Contains(stderr.String(), "recommend chmod 600") {
			t.Errorf("unexpected permission warning for 0600 env file: %s", stderr.String())
		}
		for _, secret := range []string{testPassword, testTOTPSeed} {
			if strings.Contains(stdout.String()+stderr.String(), secret) {
				t.Errorf("output unexpectedly contained secret")
			}
		}
	})

	t.Run("default .env auto-loads without overriding existing env and warns on 0644", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		workDir := t.TempDir()
		t.Chdir(workDir)

		t.Setenv("MF_EMAIL", testEmail) // takes precedence over .env value

		srv := newFakeMFServer(t, expectedTOTP, false)
		stateDir := filepath.Join(workDir, "auto-state")
		content := strings.Join([]string{
			"MF_EMAIL=wrong-overridden@example.com",
			"MF_PASSWORD=" + testPassword,
			"MF_TOTP_SEED=" + testTOTPSeed,
			"MF_STATE_DIR=" + stateDir,
		}, "\n") + "\n"
		if writeErr := os.WriteFile(filepath.Join(workDir, ".env"), []byte(content), 0o644); writeErr != nil {
			t.Fatalf("write .env: %v", writeErr)
		}

		var stdout, stderr bytes.Buffer
		code := runWithOptions(
			t.Context(),
			[]string{
				"check-login",
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &stdout,
				stderr:     &stderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if code != exitSuccess {
			t.Fatalf("check-login with default .env exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}
		if !strings.Contains(stderr.String(), "recommend chmod 600") {
			t.Errorf("expected chmod 600 warning for 0644 .env; stderr=%s", stderr.String())
		}
	})

	t.Run("missing explicit env-file returns exit code 1", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		var stdout, stderr bytes.Buffer
		code := run(
			t.Context(),
			[]string{"status", "-env-file", filepath.Join(t.TempDir(), "missing.env")},
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Errorf("missing -env-file exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
	})

	t.Run("malformed env-file returns exit code 1 without leaking values", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		envPath := filepath.Join(t.TempDir(), "bad.env")
		const dummySecret = "dummy-malformed-secret-98765"
		content := "MF_EMAIL=" + testEmail + "\nINVALID KEY=" + dummySecret + "\nMF_PASSWORD=\"" + dummySecret + "\n"
		if writeErr := os.WriteFile(envPath, []byte(content), 0o600); writeErr != nil {
			t.Fatalf("write malformed env file: %v", writeErr)
		}

		var stdout, stderr bytes.Buffer
		code := run(
			t.Context(),
			[]string{"status", "-env-file", envPath},
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Errorf("malformed -env-file exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
		if !strings.Contains(stderr.String(), envPath) ||
			!strings.Contains(stderr.String(), "parse env file") ||
			!strings.Contains(stderr.String(), "invalid syntax") {
			t.Errorf("expected parse diagnostic with file path %q in stderr; got %s", envPath, stderr.String())
		}
		combined := stdout.String() + stderr.String()
		if strings.Contains(combined, dummySecret) {
			t.Errorf("output unexpectedly contained dummy secret %q", dummySecret)
		}
	})

	t.Run("default .env named pipe with no writer returns exit code 1 promptly", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		workDir := t.TempDir()
		t.Chdir(workDir)

		fifoPath := filepath.Join(workDir, ".env")
		if mkErr := syscall.Mkfifo(fifoPath, 0o600); mkErr != nil {
			t.Fatalf("Mkfifo: %v", mkErr)
		}

		var stdout, stderr bytes.Buffer
		start := time.Now()
		code := run(
			t.Context(),
			[]string{"status", "-state-dir", t.TempDir()},
			&stdout,
			&stderr,
		)
		elapsed := time.Since(start)
		if code != exitRuntime {
			t.Fatalf("status with fifo .env exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("status with fifo .env took %v, expected < 200ms without blocking", elapsed)
		}
		if !strings.Contains(stderr.String(), "not a regular file") {
			t.Errorf("expected non-regular file error in stderr, got: %s", stderr.String())
		}
	})

	t.Run("explicit -env-file named pipe with no writer returns exit code 1 promptly", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		fifoPath := filepath.Join(t.TempDir(), "mf.env.fifo")
		if mkErr := syscall.Mkfifo(fifoPath, 0o600); mkErr != nil {
			t.Fatalf("Mkfifo: %v", mkErr)
		}

		var stdout, stderr bytes.Buffer
		start := time.Now()
		code := run(
			t.Context(),
			[]string{"status", "-state-dir", t.TempDir(), "-env-file", fifoPath},
			&stdout,
			&stderr,
		)
		elapsed := time.Since(start)
		if code != exitRuntime {
			t.Fatalf("status with explicit fifo -env-file exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
		if elapsed >= 200*time.Millisecond {
			t.Fatalf("status with explicit fifo -env-file took %v, expected < 200ms without blocking", elapsed)
		}
		if !strings.Contains(stderr.String(), "not a regular file") {
			t.Errorf("expected non-regular file error in stderr, got: %s", stderr.String())
		}
	})

	t.Run("oversized explicit env-file returns exit code 1", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		envPath := filepath.Join(t.TempDir(), "oversized.env")
		f, createErr := os.Create(envPath)
		if createErr != nil {
			t.Fatalf("os.Create: %v", createErr)
		}
		if truncErr := f.Truncate(maxEnvBytes + 1); truncErr != nil {
			_ = f.Close()
			t.Fatalf("Truncate: %v", truncErr)
		}
		_ = f.Close()

		var stdout, stderr bytes.Buffer
		code := run(
			t.Context(),
			[]string{"status", "-state-dir", t.TempDir(), "-env-file", envPath},
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Fatalf("oversized -env-file exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
		if !strings.Contains(stderr.String(), "exceeds maximum allowed size") {
			t.Errorf("expected size-exceeded error in stderr, got: %s", stderr.String())
		}
	})

	t.Run("default .env directory is ignored", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		workDir := t.TempDir()
		t.Chdir(workDir)

		if mkErr := os.Mkdir(filepath.Join(workDir, ".env"), 0o700); mkErr != nil {
			t.Fatalf("Mkdir .env: %v", mkErr)
		}

		var stdout, stderr bytes.Buffer
		code := run(
			t.Context(),
			[]string{"status", "-state-dir", t.TempDir()},
			&stdout,
			&stderr,
		)
		if code != exitSuccess {
			t.Fatalf("status with directory .env exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}
	})

	t.Run("explicit -env-file directory returns exit code 1", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		envDir := filepath.Join(t.TempDir(), "envdir")
		if mkErr := os.Mkdir(envDir, 0o700); mkErr != nil {
			t.Fatalf("Mkdir envdir: %v", mkErr)
		}

		var stdout, stderr bytes.Buffer
		code := run(
			t.Context(),
			[]string{"status", "-state-dir", t.TempDir(), "-env-file", envDir},
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Fatalf("status with directory -env-file exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}
		if !strings.Contains(stderr.String(), "is a directory") {
			t.Errorf("expected directory error in stderr, got: %s", stderr.String())
		}
	})

	t.Run("default .env with 0400 mode executes without permission warning", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		workDir := t.TempDir()
		t.Chdir(workDir)

		envPath := filepath.Join(workDir, ".env")
		if writeErr := os.WriteFile(envPath, []byte("MF_EMAIL=readonly@example.com\n"), 0o600); writeErr != nil {
			t.Fatalf("write .env: %v", writeErr)
		}
		if chmodErr := os.Chmod(envPath, 0o400); chmodErr != nil {
			t.Fatalf("chmod .env: %v", chmodErr)
		}

		var stdout, stderr bytes.Buffer
		code := run(
			t.Context(),
			[]string{"status", "-state-dir", t.TempDir()},
			&stdout,
			&stderr,
		)
		if code != exitSuccess {
			t.Fatalf("status with 0400 .env exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}
		if strings.Contains(stderr.String(), "recommend chmod 600") {
			t.Errorf("unexpected permission warning for 0400 .env: %s", stderr.String())
		}
	})

	t.Run("default .env with 0700 mode warns on owner execute bit but still executes", func(t *testing.T) {
		unsetEnvForTest(t, envKeys...)
		workDir := t.TempDir()
		t.Chdir(workDir)

		envPath := filepath.Join(workDir, ".env")
		if writeErr := os.WriteFile(envPath, []byte("MF_EMAIL=exec@example.com\n"), 0o600); writeErr != nil {
			t.Fatalf("write .env: %v", writeErr)
		}
		if chmodErr := os.Chmod(envPath, 0o700); chmodErr != nil {
			t.Fatalf("chmod .env: %v", chmodErr)
		}

		var stdout, stderr bytes.Buffer
		code := run(
			t.Context(),
			[]string{"status", "-state-dir", t.TempDir()},
			&stdout,
			&stderr,
		)
		if code != exitSuccess {
			t.Fatalf("status with 0700 .env exit code = %d, want %d; stderr=%s", code, exitSuccess, stderr.String())
		}
		if !strings.Contains(stderr.String(), "recommend chmod 600") || !strings.Contains(stderr.String(), "0700") {
			t.Errorf("expected chmod 600 warning with mode 0700 for 0700 .env; stderr=%s", stderr.String())
		}
	})
}

func TestIsEnvFileModeSecure(t *testing.T) {
	tests := []struct {
		name     string
		mode     os.FileMode
		wantOK   bool
		wantMode string
	}{
		{name: "0600", mode: 0o600, wantOK: true, wantMode: "0600"},
		{name: "0400", mode: 0o400, wantOK: true, wantMode: "0400"},
		{name: "0200", mode: 0o200, wantOK: true, wantMode: "0200"},
		{name: "0000", mode: 0o000, wantOK: true, wantMode: "0000"},
		{name: "0644", mode: 0o644, wantOK: false, wantMode: "0644"},
		{name: "0640", mode: 0o640, wantOK: false, wantMode: "0640"},
		{name: "0604", mode: 0o604, wantOK: false, wantMode: "0604"},
		{name: "0700", mode: 0o700, wantOK: false, wantMode: "0700"},
		{name: "0755", mode: 0o755, wantOK: false, wantMode: "0755"},
		{name: "setuid", mode: 0o600 | os.ModeSetuid, wantOK: false, wantMode: "4600"},
		{name: "setgid", mode: 0o600 | os.ModeSetgid, wantOK: false, wantMode: "2600"},
		{name: "sticky", mode: 0o600 | os.ModeSticky, wantOK: false, wantMode: "1600"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isEnvFileModeSecure(tc.mode); got != tc.wantOK {
				t.Errorf("isEnvFileModeSecure(%v) = %t, want %t", tc.mode, got, tc.wantOK)
			}
			if gotMode := formatEnvFileMode(tc.mode); gotMode != tc.wantMode {
				t.Errorf("formatEnvFileMode(%v) = %q, want %q", tc.mode, gotMode, tc.wantMode)
			}
		})
	}
}

func TestStateLockSerialization(t *testing.T) {
	isolateOperatorEnv(t)

	fixedTime := time.Date(2026, 6, 3, 13, 30, 0, 0, time.UTC) // 2026-06-03 22:30 JST
	clk := clock.NewFixed(fixedTime)
	expectedTOTP, err := totp.Generate(testTOTPSeed, fixedTime)
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}

	t.Run("locked state dir blocks import-session without modifying cookies.json", func(t *testing.T) {
		isolateOperatorEnv(t)
		stateDir := t.TempDir()
		origCookies := []state.StoredCookie{
			{Name: "mf_session", Value: "existing-cookie-keep-me", Path: "/", Domain: "moneyforward.com"},
		}
		store := state.NewStore(stateDir)
		if saveErr := store.Cookies().Save(origCookies); saveErr != nil {
			t.Fatalf("Cookies().Save: %v", saveErr)
		}

		lock, lockErr := state.TryAcquireLock(stateDir)
		if lockErr != nil {
			t.Fatalf("TryAcquireLock: %v", lockErr)
		}
		defer func() {
			_ = lock.Release()
		}()

		newCookiesJSON := `[{"name":"mf_session","value":"overwrite-attempt","path":"/","domain":"moneyforward.com"}]`
		var stdout, stderr bytes.Buffer
		code := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir},
			strings.NewReader(newCookiesJSON),
			&stdout,
			&stderr,
		)
		if code != exitRuntime {
			t.Fatalf("import-session while locked exit code = %d, want %d; stderr=%s", code, exitRuntime, stderr.String())
		}

		loaded, loadErr := store.Cookies().Load()
		if loadErr != nil {
			t.Fatalf("Cookies().Load: %v", loadErr)
		}
		if !slices.Equal(loaded, origCookies) {
			t.Fatalf("cookies.json modified while locked: got %+v, want %+v", loaded, origCookies)
		}
	})

	t.Run("locked state dir skips refresh with exit 0 and fails check-login with exit 1", func(t *testing.T) {
		isolateOperatorEnv(t)
		stateDir := t.TempDir()
		srv := newFakeMFServer(t, expectedTOTP, false)

		t.Setenv("MF_EMAIL", testEmail)
		t.Setenv("MF_PASSWORD", testPassword)
		t.Setenv("MF_TOTP_SEED", testTOTPSeed)

		lock, lockErr := state.TryAcquireLock(stateDir)
		if lockErr != nil {
			t.Fatalf("TryAcquireLock: %v", lockErr)
		}
		defer func() {
			_ = lock.Release()
		}()

		var refreshStdout, refreshStderr bytes.Buffer
		refreshCode := runWithOptions(
			t.Context(),
			[]string{
				"refresh",
				"-state-dir", stateDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &refreshStdout,
				stderr:     &refreshStderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if refreshCode != exitSuccess {
			t.Fatalf("refresh while locked exit code = %d, want %d; stderr=%s", refreshCode, exitSuccess, refreshStderr.String())
		}
		var out refreshOutput
		if decErr := json.Unmarshal(refreshStdout.Bytes(), &out); decErr != nil {
			t.Fatalf("decode refresh output: %v; output=%s", decErr, refreshStdout.String())
		}
		if out.Outcome != runner.OutcomeSkippedLocked {
			t.Fatalf("refresh outcome while locked = %q, want %q", out.Outcome, runner.OutcomeSkippedLocked)
		}

		var checkStdout, checkStderr bytes.Buffer
		checkCode := runWithOptions(
			t.Context(),
			[]string{
				"check-login",
				"-state-dir", stateDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &checkStdout,
				stderr:     &checkStderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if checkCode != exitRuntime {
			t.Fatalf("check-login while locked exit code = %d, want %d; stderr=%s", checkCode, exitRuntime, checkStderr.String())
		}
		if srv.signInCalls.Load() != 0 || srv.refreshCalls.Load() != 0 {
			t.Fatalf("expected 0 server calls while locked, got signIn=%d refresh=%d", srv.signInCalls.Load(), srv.refreshCalls.Load())
		}
	})

	t.Run("refresh loads cookies imported before it runs without nested lock errors", func(t *testing.T) {
		isolateOperatorEnv(t)
		stateDir := t.TempDir()
		srv := newFakeMFServer(t, expectedTOTP, false)

		cookiesJSON, marshalErr := json.Marshal([]state.StoredCookie{
			{
				Name:     "mf_session",
				Value:    testCookie,
				Path:     "/",
				Domain:   "127.0.0.1",
				Secure:   true,
				HttpOnly: true,
			},
		})
		if marshalErr != nil {
			t.Fatalf("marshal cookies: %v", marshalErr)
		}

		var importStdout, importStderr bytes.Buffer
		importCode := runWithIO(
			t.Context(),
			[]string{"import-session", "-state-dir", stateDir},
			bytes.NewReader(cookiesJSON),
			&importStdout,
			&importStderr,
		)
		if importCode != exitSuccess {
			t.Fatalf("import-session exit code = %d, want %d; stderr=%s", importCode, exitSuccess, importStderr.String())
		}

		var refreshStdout, refreshStderr bytes.Buffer
		refreshCode := runWithOptions(
			t.Context(),
			[]string{
				"refresh",
				"-state-dir", stateDir,
				"-base-url", srv.server.URL,
				"-id-base-url", srv.server.URL,
				"-webhook-url", "",
			},
			runOptions{
				stdin:      strings.NewReader(""),
				stdout:     &refreshStdout,
				stderr:     &refreshStderr,
				httpClient: srv.server.Client(),
				clock:      clk,
			},
		)
		if refreshCode != exitSuccess {
			t.Fatalf("refresh after import-session exit code = %d, want %d; stderr=%s", refreshCode, exitSuccess, refreshStderr.String())
		}

		var out refreshOutput
		if decErr := json.Unmarshal(refreshStdout.Bytes(), &out); decErr != nil {
			t.Fatalf("decode refresh output: %v; output=%s", decErr, refreshStdout.String())
		}
		if out.Outcome != runner.OutcomeAcknowledged {
			t.Fatalf("outcome = %q, want %q", out.Outcome, runner.OutcomeAcknowledged)
		}
		if out.Reauthenticated {
			t.Fatalf("reauthenticated = true, want false when imported cookies are valid")
		}
		if srv.signInCalls.Load() != 0 || srv.refreshCalls.Load() != 1 {
			t.Fatalf("calls = (signIn=%d refresh=%d), want (0, 1)", srv.signInCalls.Load(), srv.refreshCalls.Load())
		}
	})
}

func TestCheckLoginUsesEmptyCookieJarEvenWhenValidSessionSaved(t *testing.T) {
	isolateOperatorEnv(t)

	fixedTime := time.Date(2026, 6, 4, 13, 30, 0, 0, time.UTC) // 2026-06-04 22:30 JST
	clk := clock.NewFixed(fixedTime)
	expectedTOTP, err := totp.Generate(testTOTPSeed, fixedTime)
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}

	const preSavedSession = "pre-existing-valid-session-cookie"
	const freshSession = "newly-issued-session-cookie"

	var signInCookieSeen atomic.Bool
	var passwordAttempts atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("GET /accounts", func(w http.ResponseWriter, r *http.Request) {
		c, cookieErr := r.Cookie("mf_session")
		if cookieErr != nil || (c.Value != preSavedSession && c.Value != freshSession) {
			http.Redirect(w, r, "/sign_in", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="csrf-acct-1"></head><body data-mf-authenticated="true"><div id="accounts_summary">OK</div></body></html>`))
	})
	mux.HandleFunc("GET /sign_in", func(w http.ResponseWriter, r *http.Request) {
		if c, cookieErr := r.Cookie("mf_session"); cookieErr == nil && c.Value == preSavedSession {
			signInCookieSeen.Store(true)
			// Redirect directly to /accounts, bypassing password verification if a valid cookie is sent.
			http.Redirect(w, r, "/accounts", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body data-mf-page="sign_in">
			<form action="/sign_in/password" method="post">
				<input type="hidden" name="authenticity_token" value="csrf-login-1">
				<input type="email" name="mfid_user[email]">
				<input type="password" name="mfid_user[password]">
			</form>
		</body></html>`))
	})
	mux.HandleFunc("POST /sign_in/password", func(w http.ResponseWriter, r *http.Request) {
		passwordAttempts.Add(1)
		if parseErr := r.ParseForm(); parseErr != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.FormValue("mfid_user[email]") != testEmail || r.FormValue("mfid_user[password]") != testPassword {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<html><body data-mf-page="sign_in"><div data-mf-error="true">Invalid credentials</div></body></html>`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body data-mf-page="totp">
			<form action="/sign_in/totp" method="post">
				<input type="hidden" name="authenticity_token" value="csrf-totp-1">
				<input type="text" name="otp_attempt">
			</form>
		</body></html>`))
	})
	mux.HandleFunc("POST /sign_in/totp", func(w http.ResponseWriter, r *http.Request) {
		if parseErr := r.ParseForm(); parseErr != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.FormValue("otp_attempt") != expectedTOTP {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<html><body data-mf-page="totp"><div data-mf-error="true">Invalid TOTP</div></body></html>`))
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     "mf_session",
			Value:    freshSession,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
		})
		http.Redirect(w, r, "/accounts", http.StatusFound)
	})

	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)

	stateDir := t.TempDir()
	store := state.NewStore(stateDir)
	savedOrig := []state.StoredCookie{
		{
			Name:     "mf_session",
			Value:    preSavedSession,
			Path:     "/",
			Domain:   "127.0.0.1",
			Secure:   true,
			HttpOnly: true,
		},
	}
	if saveErr := store.Cookies().Save(savedOrig); saveErr != nil {
		t.Fatalf("Cookies().Save: %v", saveErr)
	}

	t.Setenv("MF_EMAIL", testEmail)
	t.Setenv("MF_PASSWORD", "wrong-password-for-check-login")
	t.Setenv("MF_TOTP_SEED", testTOTPSeed)

	var stdout, stderr bytes.Buffer
	failCode := runWithOptions(
		t.Context(),
		[]string{
			"check-login",
			"-state-dir", stateDir,
			"-base-url", srv.URL,
			"-id-base-url", srv.URL,
			"-webhook-url", "",
		},
		runOptions{
			stdin:      strings.NewReader(""),
			stdout:     &stdout,
			stderr:     &stderr,
			httpClient: srv.Client(),
			clock:      clk,
		},
	)
	if failCode != exitRuntime {
		t.Fatalf("check-login with wrong password exit code = %d, want %d; stderr=%s", failCode, exitRuntime, stderr.String())
	}
	if signInCookieSeen.Load() {
		t.Fatal("GET /sign_in unexpectedly received pre-saved mf_session cookie")
	}
	if passwordAttempts.Load() != 1 {
		t.Fatalf("passwordAttempts = %d, want 1", passwordAttempts.Load())
	}

	loadedAfterFail, loadErr := store.Cookies().Load()
	if loadErr != nil {
		t.Fatalf("Cookies().Load after failure: %v", loadErr)
	}
	if !slices.Equal(loadedAfterFail, savedOrig) {
		t.Fatalf("cookies.json after failed check-login = %+v, want original %+v intact", loadedAfterFail, savedOrig)
	}

	// Now run check-login with the correct password and verify cookies.json is replaced.
	t.Setenv("MF_PASSWORD", testPassword)
	stdout.Reset()
	stderr.Reset()
	okCode := runWithOptions(
		t.Context(),
		[]string{
			"check-login",
			"-state-dir", stateDir,
			"-base-url", srv.URL,
			"-id-base-url", srv.URL,
			"-webhook-url", "",
		},
		runOptions{
			stdin:      strings.NewReader(""),
			stdout:     &stdout,
			stderr:     &stderr,
			httpClient: srv.Client(),
			clock:      clk,
		},
	)
	if okCode != exitSuccess {
		t.Fatalf("check-login with valid password exit code = %d, want %d; stderr=%s", okCode, exitSuccess, stderr.String())
	}

	loadedAfterOK, loadErr := store.Cookies().Load()
	if loadErr != nil {
		t.Fatalf("Cookies().Load after success: %v", loadErr)
	}
	if len(loadedAfterOK) != 1 || loadedAfterOK[0].Value != freshSession {
		t.Fatalf("cookies.json after valid check-login = %+v, want fresh session %q", loadedAfterOK, freshSession)
	}
}

func TestRefreshRejectsStateReuseAcrossEndpoints(t *testing.T) {
	isolateOperatorEnv(t)

	fixedTime := time.Date(2026, 6, 5, 13, 30, 0, 0, time.UTC) // 2026-06-05 22:30 JST
	clk := clock.NewFixed(fixedTime)
	expectedTOTP, err := totp.Generate(testTOTPSeed, fixedTime)
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}

	srvA := newFakeMFServer(t, expectedTOTP, false)
	srvB := newFakeMFServer(t, expectedTOTP, false)
	stateDir := t.TempDir()

	t.Setenv("MF_EMAIL", testEmail)
	t.Setenv("MF_PASSWORD", testPassword)
	t.Setenv("MF_TOTP_SEED", testTOTPSeed)

	// First run against srvA succeeds and binds stateDir to srvA.
	var stdoutA, stderrA bytes.Buffer
	codeA := runWithOptions(
		t.Context(),
		[]string{
			"refresh",
			"-state-dir", stateDir,
			"-base-url", srvA.server.URL,
			"-id-base-url", srvA.server.URL,
			"-webhook-url", "",
		},
		runOptions{
			stdin:      strings.NewReader(""),
			stdout:     &stdoutA,
			stderr:     &stderrA,
			httpClient: srvA.server.Client(),
			clock:      clk,
		},
	)
	if codeA != exitSuccess {
		t.Fatalf("srvA refresh exit code = %d, want %d; stderr=%s", codeA, exitSuccess, stderrA.String())
	}

	var outA refreshOutput
	if decErr := json.Unmarshal(stdoutA.Bytes(), &outA); decErr != nil {
		t.Fatalf("decode srvA refresh output: %v; output=%s", decErr, stdoutA.String())
	}
	if outA.Outcome != runner.OutcomeAcknowledged {
		t.Fatalf("srvA outcome = %q, want %q", outA.Outcome, runner.OutcomeAcknowledged)
	}

	origRec, loadErr := state.NewStore(stateDir).LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord after srvA: %v", loadErr)
	}
	if origRec == nil || origRec.Target == nil {
		t.Fatalf("expected persisted Target after srvA, got %+v", origRec)
	}

	// Second run reusing stateDir against srvB must exit 1 with OutcomeFailed and 0 HTTP calls to srvB.
	var stdoutB, stderrB bytes.Buffer
	codeB := runWithOptions(
		t.Context(),
		[]string{
			"refresh",
			"-state-dir", stateDir,
			"-base-url", srvB.server.URL,
			"-id-base-url", srvB.server.URL,
			"-webhook-url", "",
		},
		runOptions{
			stdin:      strings.NewReader(""),
			stdout:     &stdoutB,
			stderr:     &stderrB,
			httpClient: srvB.server.Client(),
			clock:      clk,
		},
	)
	if codeB != exitRuntime {
		t.Fatalf("srvB refresh exit code = %d, want %d; stdout=%s stderr=%s", codeB, exitRuntime, stdoutB.String(), stderrB.String())
	}

	var outB refreshOutput
	if decErr := json.Unmarshal(stdoutB.Bytes(), &outB); decErr != nil {
		t.Fatalf("decode srvB refresh output: %v; output=%s", decErr, stdoutB.String())
	}
	if outB.Outcome != runner.OutcomeFailed {
		t.Fatalf("srvB outcome = %q, want %q", outB.Outcome, runner.OutcomeFailed)
	}
	if !strings.Contains(stderrB.String(), runner.ErrEndpointMismatch.Error()) {
		t.Fatalf("expected ErrEndpointMismatch in stderr, got: %s", stderrB.String())
	}
	if srvB.signInCalls.Load() != 0 || srvB.refreshCalls.Load() != 0 {
		t.Fatalf("srvB calls = (signIn=%d refresh=%d), want (0, 0)", srvB.signInCalls.Load(), srvB.refreshCalls.Load())
	}

	afterRec, loadErr := state.NewStore(stateDir).LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord after srvB: %v", loadErr)
	}
	if afterRec == nil || afterRec.Target == nil || *afterRec.Target != *origRec.Target {
		t.Fatalf("refresh-state.json mutated after mismatch: got %+v, want %+v", afterRec, origRec)
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "alert-state.json")); !os.IsNotExist(statErr) {
		t.Fatalf("alert-state.json should not be created on endpoint mismatch, stat err = %v", statErr)
	}
}

func TestOfflineCLIIsolationWithOperatorEnv(t *testing.T) {
	t.Chdir(t.TempDir())

	fixedTime := time.Date(2026, 6, 5, 13, 30, 0, 0, time.UTC) // 2026-06-05 22:30 JST
	clk := clock.NewFixed(fixedTime)
	expectedTOTP, err := totp.Generate(testTOTPSeed, fixedTime)
	if err != nil {
		t.Fatalf("totp.Generate: %v", err)
	}

	var operatorHits atomic.Int32
	operatorSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		operatorHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer operatorSrv.Close()

	operatorStateDir := filepath.Join(t.TempDir(), "operator-state")
	operatorSecretsDir := filepath.Join(t.TempDir(), "operator-secrets")
	operatorEnvFile := filepath.Join(t.TempDir(), "nonexistent-operator.env")

	t.Setenv("MF_BASE_URL", operatorSrv.URL)
	t.Setenv("MF_ID_BASE_URL", operatorSrv.URL)
	t.Setenv("MF_ALERT_WEBHOOK_URL", operatorSrv.URL+"/operator-webhook")
	t.Setenv("MF_SECRETS_DIR", operatorSecretsDir)
	t.Setenv("MF_ENV_FILE", operatorEnvFile)
	t.Setenv("MF_STATE_DIR", operatorStateDir)
	t.Setenv("MF_EMAIL", "operator@example.invalid")
	t.Setenv("MF_PASSWORD", "operator-password")
	t.Setenv("MF_TOTP_SEED", "AAAAAAAAAAAAAAAA")

	secretsDir := t.TempDir()
	if writeErr := os.WriteFile(filepath.Join(secretsDir, "email"), []byte(testEmail), 0o600); writeErr != nil {
		t.Fatalf("write email secret: %v", writeErr)
	}
	if writeErr := os.WriteFile(filepath.Join(secretsDir, "password"), []byte(testPassword), 0o600); writeErr != nil {
		t.Fatalf("write password secret: %v", writeErr)
	}
	if writeErr := os.WriteFile(filepath.Join(secretsDir, "totp_seed"), []byte(testTOTPSeed), 0o600); writeErr != nil {
		t.Fatalf("write totp_seed secret: %v", writeErr)
	}

	okSrv := newFakeMFServer(t, expectedTOTP, false)
	rejectSrv := newFakeMFServer(t, expectedTOTP, true)

	certPool := x509.NewCertPool()
	certPool.AddCert(operatorSrv.Certificate())
	certPool.AddCert(okSrv.server.Certificate())
	certPool.AddCert(rejectSrv.server.Certificate())
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
	defer httpClient.CloseIdleConnections()

	// 1. Pinned refresh succeeds against local fixture without touching operator endpoints or dirs.
	refreshStateDir := t.TempDir()
	var refreshStdout, refreshStderr bytes.Buffer
	refreshCode := runWithOptions(
		t.Context(),
		[]string{
			"refresh",
			"-state-dir", refreshStateDir,
			"-secrets-dir", secretsDir,
			"-env-file", "",
			"-base-url", okSrv.server.URL,
			"-id-base-url", okSrv.server.URL,
			"-webhook-url", "",
		},
		runOptions{
			stdin:      strings.NewReader(""),
			stdout:     &refreshStdout,
			stderr:     &refreshStderr,
			httpClient: httpClient,
			clock:      clk,
		},
	)
	if refreshCode != exitSuccess {
		t.Fatalf("refresh exit code = %d, want %d; stderr=%s", refreshCode, exitSuccess, refreshStderr.String())
	}
	if okSrv.refreshCalls.Load() != 1 {
		t.Errorf("okSrv.refreshCalls = %d, want 1", okSrv.refreshCalls.Load())
	}

	// 2. Pinned refresh credential failure triggers an alert via log notifier, never MF_ALERT_WEBHOOK_URL.
	failStateDir := t.TempDir()
	var failStdout, failStderr bytes.Buffer
	failCode := runWithOptions(
		t.Context(),
		[]string{
			"refresh",
			"-state-dir", failStateDir,
			"-secrets-dir", secretsDir,
			"-env-file", "",
			"-base-url", rejectSrv.server.URL,
			"-id-base-url", rejectSrv.server.URL,
			"-webhook-url", "",
		},
		runOptions{
			stdin:      strings.NewReader(""),
			stdout:     &failStdout,
			stderr:     &failStderr,
			httpClient: httpClient,
			clock:      clk,
		},
	)
	if failCode != exitRuntime {
		t.Fatalf("rejected refresh exit code = %d, want %d; stderr=%s", failCode, exitRuntime, failStderr.String())
	}
	if !strings.Contains(failStderr.String(), "auth_invalid_credentials") {
		t.Errorf("expected log alert in stderr when -webhook-url is pinned empty; stderr=%s", failStderr.String())
	}

	// 3. Pinned check-login succeeds against local fixture without hitting operator endpoints.
	checkStateDir := t.TempDir()
	var checkStdout, checkStderr bytes.Buffer
	checkCode := runWithOptions(
		t.Context(),
		[]string{
			"check-login",
			"-state-dir", checkStateDir,
			"-secrets-dir", secretsDir,
			"-env-file", "",
			"-base-url", okSrv.server.URL,
			"-id-base-url", okSrv.server.URL,
			"-webhook-url", "",
		},
		runOptions{
			stdin:      strings.NewReader(""),
			stdout:     &checkStdout,
			stderr:     &checkStderr,
			httpClient: httpClient,
			clock:      clk,
		},
	)
	if checkCode != exitSuccess {
		t.Fatalf("check-login exit code = %d, want %d; stderr=%s", checkCode, exitSuccess, checkStderr.String())
	}
	if okSrv.refreshCalls.Load() != 1 {
		t.Errorf("okSrv.refreshCalls after check-login = %d, want 1", okSrv.refreshCalls.Load())
	}

	if operatorHits.Load() != 0 {
		t.Fatalf("operator endpoint/webhook received %d hits, want 0", operatorHits.Load())
	}
	if _, statErr := os.Stat(operatorStateDir); !os.IsNotExist(statErr) {
		t.Fatalf("operator MF_STATE_DIR %q should not exist, stat err = %v", operatorStateDir, statErr)
	}
}
