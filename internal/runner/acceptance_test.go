package runner

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mf-pull/internal/alert"
	"mf-pull/internal/clock"
	"mf-pull/internal/mfclient"
	"mf-pull/internal/redact"
	"mf-pull/internal/state"
	"mf-pull/internal/totp"
)

const (
	testEmail    = "acceptance-user@example.test"
	testPassword = "FixtureSecret!2026"
	testTOTPSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // base32("12345678901234567890")
	cookieName   = "_mf_session"
)

type countingSecrets struct {
	email    string
	password string
	totpSeed string

	emailCalls    atomic.Int32
	passwordCalls atomic.Int32
	totpCalls     atomic.Int32
}

func (s *countingSecrets) Email(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.emailCalls.Add(1)
	return s.email, nil
}

func (s *countingSecrets) Password(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.passwordCalls.Add(1)
	return s.password, nil
}

func (s *countingSecrets) TOTPSeed(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.totpCalls.Add(1)
	return s.totpSeed, nil
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type capturingNotifier struct {
	mu     sync.Mutex
	alerts []alert.Alert
	logger *alert.LogNotifier
}

func (n *capturingNotifier) Notify(ctx context.Context, a alert.Alert) error {
	n.mu.Lock()
	n.alerts = append(n.alerts, a)
	n.mu.Unlock()
	if n.logger != nil {
		return n.logger.Notify(ctx, a)
	}
	return nil
}

func (n *capturingNotifier) Alerts() []alert.Alert {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]alert.Alert, len(n.alerts))
	copy(out, n.alerts)
	return out
}

func (n *capturingNotifier) Count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.alerts)
}

type verifyBehavior int

const (
	verifyRedirectSignIn verifyBehavior = iota
	verifyHTTP200SignIn
	verifyChallenge
	verifyRateLimit429
)

type signInBehavior int

const (
	signInNormal signInBehavior = iota
	signInRejectPassword
	signInRejectTOTP
	signInChallenge
)

type refreshBehavior int

const (
	refreshAccepted202 refreshBehavior = iota
	refreshUpdating200
	refreshGeneric200HTML
	refreshHijackDrop
	refreshEchoSecrets500
	refreshRedirect307
	refreshRedirect308
	refreshQueued200WithLoginMessage
	refreshHTMLNoticeBankLogin200
	refreshChallenge202
	refreshRelativeSignInForm200
	refreshGatewayCAPTCHA502
)

type fakeMFServer struct {
	t   *testing.T
	srv *httptest.Server

	mu                      sync.Mutex
	expectedEmail           string
	expectedPassword        string
	totpSeed                string
	basePath                string
	nowFn                   func() time.Time
	validSessions           map[string]bool
	nextSignInCookie        string
	rotateCookieOnRefresh   string
	verifyBehavior          verifyBehavior
	signInBehavior          signInBehavior
	refreshBehavior         refreshBehavior
	refreshRedirectLocation string
	rejectedTOTPCode        string
	onPasswordSubmit        func()
	onVerifySuccess         func(cookieVal string)
	refreshEntered          chan struct{}
	refreshRelease          <-chan struct{}

	seq                int
	verifyCSRF         string
	signInCSRF         string
	totpCSRF           string
	lastIssuedCookie   string
	lastSubmittedTOTP  string
	totalRequests      int
	postCalls          int
	verifyCalls        int
	signInGetCalls     int
	passwordPostCalls  int
	totpPostCalls      int
	refreshCalls       int
	refreshPostPaths   []string
	seenRefreshCookies []string
}

func newFakeMFServer(t *testing.T, clk clock.Clock) *fakeMFServer {
	t.Helper()
	f := &fakeMFServer{
		t:                t,
		expectedEmail:    testEmail,
		expectedPassword: testPassword,
		totpSeed:         testTOTPSeed,
		nowFn:            clk.Now,
		validSessions:    make(map[string]bool),
		nextSignInCookie: "mf-session-fresh-1",
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeMFServer) URL() string {
	return f.srv.URL
}

func (f *fakeMFServer) Host() string {
	u, err := url.Parse(f.srv.URL)
	if err != nil {
		f.t.Fatalf("parse server URL: %v", err)
	}
	return u.Hostname()
}

func (f *fakeMFServer) HTTPClient() *http.Client {
	return f.srv.Client()
}

func (f *fakeMFServer) SetValidSession(val string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.validSessions[val] = true
}

func (f *fakeMFServer) ClearSessions() {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.validSessions)
}

func (f *fakeMFServer) SetRotateCookieOnRefresh(val string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotateCookieOnRefresh = val
}

func (f *fakeMFServer) SetVerifyBehavior(b verifyBehavior) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verifyBehavior = b
}

func (f *fakeMFServer) SetSignInBehavior(b signInBehavior) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signInBehavior = b
}

func (f *fakeMFServer) SetRefreshBehavior(b refreshBehavior) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshBehavior = b
}

func (f *fakeMFServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	basePath := strings.TrimRight(f.basePath, "/")
	routePath := r.URL.Path
	prefixMatched := basePath == "" || strings.HasPrefix(r.URL.Path, basePath+"/")
	if basePath != "" && prefixMatched {
		routePath = strings.TrimPrefix(r.URL.Path, basePath)
	}
	f.totalRequests++
	if r.Method == http.MethodPost {
		f.postCalls++
		if prefixMatched && (routePath == "/faggregation_queue2" || strings.HasPrefix(routePath, "/accounts")) {
			f.refreshPostPaths = append(f.refreshPostPaths, r.URL.Path)
		}
	}
	f.mu.Unlock()

	if !prefixMatched {
		http.NotFound(w, r)
		return
	}

	switch {
	case r.Method == http.MethodGet && routePath == "/accounts":
		f.handleVerify(w, r)
	case r.Method == http.MethodGet && routePath == "/sign_in":
		f.handleSignInPage(w)
	case r.Method == http.MethodPost && routePath == "/sign_in/password":
		f.handlePasswordSubmit(w, r)
	case r.Method == http.MethodPost && routePath == "/sign_in/totp":
		f.handleTOTPSubmit(w, r)
	case r.Method == http.MethodPost && routePath == "/faggregation_queue2":
		f.handleRefresh(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeMFServer) hasValidCookie(r *http.Request) (string, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return c.Value, f.validSessions[c.Value]
}

func (f *fakeMFServer) handleVerify(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.verifyCalls++
	behavior := f.verifyBehavior
	basePath := strings.TrimRight(f.basePath, "/")
	f.mu.Unlock()

	if behavior == verifyRateLimit429 {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `<!doctype html><html><head><title>429 Too Many Requests</title></head><body>Rate limit exceeded; please retry login later.</body></html>`)
		return
	}

	if cookieVal, ok := f.hasValidCookie(r); ok {
		f.mu.Lock()
		f.seq++
		csrf := fmt.Sprintf("csrf-accounts-%d", f.seq)
		f.verifyCSRF = csrf
		hook := f.onVerifySuccess
		f.mu.Unlock()

		if hook != nil {
			hook(cookieVal)
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta name="csrf-token" content="%s"></head><body data-mf-authenticated="true"><div id="accounts_summary">Summary</div><a data-remote="true" data-method="post" href="%s/faggregation_queue2">Refresh</a></body></html>`, csrf, basePath)
		return
	}

	switch behavior {
	case verifyHTTP200SignIn:
		f.writeSignInHTML(w, http.StatusOK)
	case verifyChallenge:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<!doctype html><html><body data-mf-challenge="true">Please verify you are human (CAPTCHA)</body></html>`)
	case verifyRedirectSignIn:
		fallthrough
	default:
		http.Redirect(w, r, basePath+"/sign_in", http.StatusFound)
	}
}

func (f *fakeMFServer) handleSignInPage(w http.ResponseWriter) {
	f.mu.Lock()
	f.signInGetCalls++
	behavior := f.signInBehavior
	f.mu.Unlock()

	if behavior == signInChallenge {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<!doctype html><html><body data-mf-challenge="true">Interactive device verification required</body></html>`)
		return
	}

	f.writeSignInHTML(w, http.StatusOK)
}

func (f *fakeMFServer) writeSignInHTML(w http.ResponseWriter, status int) {
	f.mu.Lock()
	f.seq++
	csrf := fmt.Sprintf("csrf-signin-%d", f.seq)
	f.signInCSRF = csrf
	basePath := strings.TrimRight(f.basePath, "/")
	f.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>Sign In</title><meta name="csrf-token" content="%s"></head><body data-mf-page="sign_in"><form action="%s/sign_in/password" method="post"><input type="hidden" name="authenticity_token" value="%s"><input type="email" name="mfid_user[email]"><input type="password" name="mfid_user[password]"></form></body></html>`, csrf, basePath, csrf)
}

func (f *fakeMFServer) handlePasswordSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	f.passwordPostCalls++
	wantCSRF := f.signInCSRF
	wantEmail := f.expectedEmail
	wantPassword := f.expectedPassword
	behavior := f.signInBehavior
	hook := f.onPasswordSubmit
	f.mu.Unlock()

	if r.FormValue("authenticity_token") != wantCSRF || wantCSRF == "" {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}

	if hook != nil {
		hook()
	}

	if behavior == signInChallenge {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<!doctype html><html><body data-mf-challenge="true">Device verification required</body></html>`)
		return
	}

	email := r.FormValue("mfid_user[email]")
	password := r.FormValue("mfid_user[password]")
	if behavior == signInRejectPassword || email != wantEmail || password != wantPassword {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `<!doctype html><html><body data-mf-page="sign_in" data-mf-error="true">Invalid email or password</body></html>`)
		return
	}

	f.mu.Lock()
	f.seq++
	totpCSRF := fmt.Sprintf("csrf-totp-%d", f.seq)
	f.totpCSRF = totpCSRF
	basePath := strings.TrimRight(f.basePath, "/")
	f.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta name="csrf-token" content="%s"></head><body data-mf-page="totp"><form action="%s/sign_in/totp" method="post"><input type="hidden" name="authenticity_token" value="%s"><input type="text" name="otp_attempt"></form></body></html>`, totpCSRF, basePath, totpCSRF)
}

func (f *fakeMFServer) handleTOTPSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	f.totpPostCalls++
	wantCSRF := f.totpCSRF
	seed := f.totpSeed
	now := f.nowFn()
	behavior := f.signInBehavior
	rejectedCode := f.rejectedTOTPCode
	nextCookie := f.nextSignInCookie
	f.mu.Unlock()

	if r.FormValue("authenticity_token") != wantCSRF || wantCSRF == "" {
		http.Error(w, "invalid totp csrf token", http.StatusForbidden)
		return
	}

	if behavior == signInChallenge {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<!doctype html><html><body data-mf-challenge="true">CAPTCHA required</body></html>`)
		return
	}

	submitted := r.FormValue("otp_attempt")
	expectedCode, err := totp.Generate(seed, now)
	if err != nil {
		http.Error(w, "server totp error", http.StatusInternalServerError)
		return
	}

	f.mu.Lock()
	f.lastSubmittedTOTP = submitted
	f.mu.Unlock()

	if behavior == signInRejectTOTP || (rejectedCode != "" && submitted == rejectedCode) || submitted != expectedCode {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `<!doctype html><html><body data-mf-page="totp" data-mf-error="true">Invalid verification code</body></html>`)
		return
	}

	f.mu.Lock()
	f.seq++
	sessionCookie := fmt.Sprintf("%s-%d", nextCookie, f.seq)
	f.validSessions[sessionCookie] = true
	f.lastIssuedCookie = sessionCookie
	f.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    sessionCookie,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `<!doctype html><html><body>Signed in</body></html>`)
}

func (f *fakeMFServer) handleRefresh(w http.ResponseWriter, r *http.Request) {
	cookieVal, valid := f.hasValidCookie(r)
	if !valid {
		f.mu.Lock()
		basePath := strings.TrimRight(f.basePath, "/")
		f.mu.Unlock()
		http.Redirect(w, r, basePath+"/sign_in", http.StatusFound)
		return
	}

	f.mu.Lock()
	wantCSRF := f.verifyCSRF
	behavior := f.refreshBehavior
	redirectTarget := f.refreshRedirectLocation
	rotated := f.rotateCookieOnRefresh
	enteredCh := f.refreshEntered
	releaseCh := f.refreshRelease
	password := f.expectedPassword
	seed := f.totpSeed
	totpCode := f.lastSubmittedTOTP
	f.mu.Unlock()

	if r.Header.Get("X-CSRF-Token") != wantCSRF || wantCSRF == "" {
		http.Error(w, "missing or invalid X-CSRF-Token", http.StatusForbidden)
		return
	}
	if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
		http.Error(w, "missing X-Requested-With", http.StatusBadRequest)
		return
	}

	_, _ = io.Copy(io.Discard, r.Body)

	f.mu.Lock()
	f.refreshCalls++
	f.seenRefreshCookies = append(f.seenRefreshCookies, cookieVal)
	f.mu.Unlock()

	if enteredCh != nil {
		select {
		case enteredCh <- struct{}{}:
		default:
		}
	}
	if releaseCh != nil {
		<-releaseCh
	}

	if rotated != "" {
		f.mu.Lock()
		delete(f.validSessions, cookieVal)
		f.validSessions[rotated] = true
		f.lastIssuedCookie = rotated
		f.mu.Unlock()

		http.SetCookie(w, &http.Cookie{
			Name:     cookieName,
			Value:    rotated,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		})
	}

	switch behavior {
	case refreshHijackDrop:
		hj, ok := w.(http.Hijacker)
		if !ok {
			f.t.Errorf("ResponseWriter does not implement http.Hijacker")
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			f.t.Errorf("Hijack failed: %v", err)
			return
		}
		_ = conn.Close()
		return

	case refreshEchoSecrets500:
		echo := fmt.Sprintf("echoed: %s %s %s %s", password, seed, totpCode, cookieVal)
		w.Header().Set("X-Echo-Secrets", echo)
		w.Header().Set("Set-Cookie", fmt.Sprintf("%s=%s; Path=/; HttpOnly; Secure", cookieName, cookieVal))
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "upstream error: "+echo)
		return

	case refreshGeneric200HTML:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<html><body>OK</body></html>`)
		return

	case refreshUpdating200:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"updating","accounts_updating":true}`)
		return

	case refreshQueued200WithLoginMessage:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"queued","accounts_updating":true,"message":"Refresh queued; some bank logins may take a moment"}`)
		return

	case refreshHTMLNoticeBankLogin200:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<html><head><title>Bank login temporarily unavailable</title></head><body><h1>Bank login temporarily unavailable</h1></body></html>`)
		return

	case refreshChallenge202:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `<html><body data-mf-challenge="true">Please verify you are human (captcha)</body></html>`)
		return

	case refreshRelativeSignInForm200:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `<html><body><form action="accounts/sign_in/password" method="post"><input type="password" name="password"></form></body></html>`)
		return

	case refreshGatewayCAPTCHA502:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1><p>If your browser failed a CAPTCHA or upstream check, please try again later.</p></body></html>`)
		return

	case refreshRedirect307:
		if redirectTarget == "" {
			redirectTarget = "/accounts/refresh_all_v2"
		}
		http.Redirect(w, r, redirectTarget, http.StatusTemporaryRedirect)
		return

	case refreshRedirect308:
		if redirectTarget == "" {
			redirectTarget = "/accounts/refresh_all_v2"
		}
		http.Redirect(w, r, redirectTarget, http.StatusPermanentRedirect)
		return

	case refreshAccepted202:
		fallthrough
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"status":"accepted","accounts_updating":true}`)
	}
}

type acceptanceHarness struct {
	dir        string
	store      *state.Store
	clk        *clock.FixedClock
	srv        *fakeMFServer
	basePath   string
	idBaseURL  string
	httpClient *http.Client
	creds      *countingSecrets
	scrubber   *redact.Scrubber
	logBuf     *syncBuffer
	logger     *slog.Logger
	alerts     *capturingNotifier
	notifier   *alert.DedupNotifier
}

func newDualTLSClient(servers ...*httptest.Server) *http.Client {
	pool := x509.NewCertPool()
	for _, srv := range servers {
		if srv != nil && srv.Certificate() != nil {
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

func newAcceptanceHarness(t *testing.T, startTime time.Time) *acceptanceHarness {
	t.Helper()
	dir := t.TempDir()
	store := state.NewStore(dir)
	clk := clock.NewFixed(startTime)
	srv := newFakeMFServer(t, clk)
	creds := &countingSecrets{
		email:    testEmail,
		password: testPassword,
		totpSeed: testTOTPSeed,
	}
	scrubber := redact.NewScrubber()
	logBuf := &syncBuffer{}
	logger := slog.New(redact.NewSlogHandler(
		slog.NewJSONHandler(logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}),
		scrubber,
	))
	capNotif := &capturingNotifier{
		logger: alert.NewLogNotifier(logger),
	}
	notifier := alert.NewDedupNotifier(capNotif, &AlertStateAdapter{Store: store}, scrubber, clk.Now)

	return &acceptanceHarness{
		dir:      dir,
		store:    store,
		clk:      clk,
		srv:      srv,
		creds:    creds,
		scrubber: scrubber,
		logBuf:   logBuf,
		logger:   logger,
		alerts:   capNotif,
		notifier: notifier,
	}
}

func (h *acceptanceHarness) newRunner(t *testing.T, store *state.Store) *Runner {
	t.Helper()
	if store == nil {
		store = h.store
	}
	baseURL := h.srv.URL() + strings.TrimRight(h.basePath, "/")
	idBase := baseURL
	if h.idBaseURL != "" {
		idBase = h.idBaseURL
	}
	httpClient := h.srv.HTTPClient()
	if h.httpClient != nil {
		httpClient = h.httpClient
	}

	r, err := New(Config{
		Store: store,
		ClientFactory: func(cookies []state.StoredCookie) (MFClient, error) {
			return mfclient.New(mfclient.Config{
				Endpoints: mfclient.Endpoints{
					BaseURL:   baseURL,
					IDBaseURL: idBase,
				},
				HTTPClient:     httpClient,
				Clock:          h.clk,
				Scrubber:       h.scrubber,
				Logger:         h.logger,
				InitialCookies: cookies,
			})
		},
		Creds:    h.creds,
		Clock:    h.clk,
		Notifier: h.notifier,
		Logger:   h.logger,
		Target: state.EndpointTarget{
			BaseURL:   baseURL,
			IDBaseURL: idBase,
		},
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}
	return r
}

func seedCookie(t *testing.T, h *acceptanceHarness, val string) {
	t.Helper()
	err := h.store.Cookies().Save([]state.StoredCookie{
		{
			Name:     cookieName,
			Value:    val,
			Path:     "/",
			Domain:   h.srv.Host(),
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		},
	})
	if err != nil {
		t.Fatalf("seedCookie Save: %v", err)
	}
}

// Acceptance Row 1: Saved session works and the server rotates its cookie.
func TestAcceptance_SavedSessionRotatesCookieWithoutReadingCredentials(t *testing.T) {
	t.Parallel()

	h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	const initialCookie = "saved-cookie-v1"
	const rotatedCookie = "rotated-cookie-v2"

	h.srv.SetValidSession(initialCookie)
	h.srv.SetRotateCookieOnRefresh(rotatedCookie)
	seedCookie(t, h, initialCookie)

	r1 := h.newRunner(t, nil)
	res1, err := r1.Run(t.Context())
	if err != nil {
		t.Fatalf("first Run error: %v", err)
	}
	if res1.Outcome != OutcomeAcknowledged || res1.Reauthenticated {
		t.Fatalf("first Run result = %+v, want OutcomeAcknowledged without reauth", res1)
	}
	if h.creds.emailCalls.Load() != 0 || h.creds.passwordCalls.Load() != 0 || h.creds.totpCalls.Load() != 0 {
		t.Fatalf("credentials read on saved session: email=%d password=%d totp=%d",
			h.creds.emailCalls.Load(), h.creds.passwordCalls.Load(), h.creds.totpCalls.Load())
	}

	savedCookies, err := h.store.Cookies().Load()
	if err != nil {
		t.Fatalf("Cookies().Load after rotation: %v", err)
	}
	if len(savedCookies) != 1 || savedCookies[0].Value != rotatedCookie {
		t.Fatalf("savedCookies = %+v, want single cookie %q", savedCookies, rotatedCookie)
	}

	// Second independent process on the next Tokyo date uses rotatedCookie and reads 0 credentials.
	h.clk.Advance(24 * time.Hour)
	h.srv.SetRotateCookieOnRefresh("")

	r2 := h.newRunner(t, nil)
	res2, err := r2.Run(t.Context())
	if err != nil {
		t.Fatalf("second Run error: %v", err)
	}
	if res2.Outcome != OutcomeAcknowledged || res2.Reauthenticated {
		t.Fatalf("second Run result = %+v, want OutcomeAcknowledged without reauth", res2)
	}
	if h.creds.emailCalls.Load() != 0 || h.creds.passwordCalls.Load() != 0 || h.creds.totpCalls.Load() != 0 {
		t.Fatalf("credentials read on second run: email=%d password=%d totp=%d",
			h.creds.emailCalls.Load(), h.creds.passwordCalls.Load(), h.creds.totpCalls.Load())
	}

	h.srv.mu.Lock()
	seen := append([]string(nil), h.srv.seenRefreshCookies...)
	h.srv.mu.Unlock()
	if len(seen) != 2 || seen[0] != initialCookie || seen[1] != rotatedCookie {
		t.Fatalf("refresh cookies seen = %v, want [%q %q]", seen, initialCookie, rotatedCookie)
	}
}

// Acceptance Row 2: Session expires remotely.
func TestAcceptance_SessionExpiresRemotely(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		behavior verifyBehavior
	}{
		{name: "RedirectToSignIn", behavior: verifyRedirectSignIn},
		{name: "SignInPageWithHTTP200", behavior: verifyHTTP200SignIn},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			h.srv.SetVerifyBehavior(tc.behavior)
			seedCookie(t, h, "stale-expired-cookie")

			r := h.newRunner(t, nil)
			res, err := r.Run(t.Context())
			if err != nil {
				t.Fatalf("Run error: %v", err)
			}
			if res.Outcome != OutcomeAcknowledged || !res.Reauthenticated {
				t.Fatalf("Run result = %+v, want OutcomeAcknowledged with Reauthenticated=true", res)
			}

			h.srv.mu.Lock()
			signInGets := h.srv.signInGetCalls
			pwPosts := h.srv.passwordPostCalls
			totpPosts := h.srv.totpPostCalls
			verifies := h.srv.verifyCalls
			refreshes := h.srv.refreshCalls
			h.srv.mu.Unlock()

			if signInGets != 1 || pwPosts != 1 || totpPosts != 1 {
				t.Fatalf("expected single sign-in attempt, got get=%d pw=%d totp=%d", signInGets, pwPosts, totpPosts)
			}
			if verifies != 2 {
				t.Fatalf("verifyCalls = %d, want 2 (initial expired check + post-signin verification)", verifies)
			}
			if refreshes != 1 {
				t.Fatalf("refreshCalls = %d, want 1", refreshes)
			}
		})
	}
}

// Acceptance Row 3: TOTP clock crosses a code boundary.
func TestAcceptance_TOTPClockCrossesBoundary(t *testing.T) {
	t.Parallel()

	// RFC 6238 SHA1 test vector: secret "12345678901234567890" at t=59 -> 8-digit "94287082", 6-digit "287082".
	rawSecret := []byte("12345678901234567890")
	if gotSeed := base32.StdEncoding.EncodeToString(rawSecret); gotSeed != testTOTPSeed {
		t.Fatalf("encoded seed = %q, want %q", gotSeed, testTOTPSeed)
	}
	t59 := time.Unix(59, 0).UTC()
	vec8, err := totp.GenerateRaw(rawSecret, t59, totp.Options{
		Digits:    8,
		Period:    30 * time.Second,
		Algorithm: totp.AlgorithmSHA1,
	})
	if err != nil {
		t.Fatalf("GenerateRaw(t=59): %v", err)
	}
	if vec8 != "94287082" {
		t.Fatalf("RFC 6238 8-digit vector at t=59 = %q, want %q", vec8, "94287082")
	}
	code59, err := totp.Generate(testTOTPSeed, t59)
	if err != nil {
		t.Fatalf("totp.Generate(t=59): %v", err)
	}
	if code59 != "287082" {
		t.Fatalf("6-digit TOTP at t=59 = %q, want %q", code59, "287082")
	}

	h := newAcceptanceHarness(t, t59)
	seedCookie(t, h, "expired-at-t59")

	t61 := time.Unix(61, 0).UTC()
	code61, err := totp.Generate(testTOTPSeed, t61)
	if err != nil {
		t.Fatalf("totp.Generate(t=61): %v", err)
	}
	if code61 == code59 {
		t.Fatalf("expected distinct TOTP codes across boundary t=59 (%s) and t=61 (%s)", code59, code61)
	}

	h.srv.mu.Lock()
	h.srv.rejectedTOTPCode = code59
	h.srv.onPasswordSubmit = func() {
		h.clk.Set(t61)
	}
	h.srv.mu.Unlock()

	r := h.newRunner(t, nil)
	res, err := r.Run(t.Context())
	if err != nil {
		t.Fatalf("Run across TOTP boundary failed: %v", err)
	}
	if res.Outcome != OutcomeAcknowledged || !res.Reauthenticated {
		t.Fatalf("Run result = %+v, want OutcomeAcknowledged with Reauthenticated=true", res)
	}

	h.srv.mu.Lock()
	submitted := h.srv.lastSubmittedTOTP
	refreshes := h.srv.refreshCalls
	h.srv.mu.Unlock()

	if submitted != code61 {
		t.Fatalf("submitted TOTP = %q, want t=61 code %q (rejected t=59 code %q)", submitted, code61, code59)
	}
	if refreshes != 1 {
		t.Fatalf("refreshCalls = %d, want 1", refreshes)
	}
}

// Acceptance Row 4: Password or TOTP is rejected, or an interactive challenge appears.
func TestAcceptance_AuthRejectedOrInteractiveChallenge(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		signInBehavior signInBehavior
		wantErr        error
		wantAlertKey   string
	}{
		{
			name:           "PasswordRejected",
			signInBehavior: signInRejectPassword,
			wantErr:        mfclient.ErrInvalidCredentials,
			wantAlertKey:   "auth_invalid_credentials",
		},
		{
			name:           "TOTPRejected",
			signInBehavior: signInRejectTOTP,
			wantErr:        mfclient.ErrInvalidTOTP,
			wantAlertKey:   "auth_invalid_totp",
		},
		{
			name:           "InteractiveChallenge",
			signInBehavior: signInChallenge,
			wantErr:        mfclient.ErrInteractiveChallenge,
			wantAlertKey:   "auth_interactive_challenge",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			h.srv.SetSignInBehavior(tc.signInBehavior)

			// 1st failure: stops before refresh, returns error, sends 1 actionable alert.
			r1 := h.newRunner(t, nil)
			res1, err1 := r1.Run(t.Context())
			if !errors.Is(err1, tc.wantErr) {
				t.Fatalf("1st Run error = %v, want %v", err1, tc.wantErr)
			}
			if res1.Outcome != OutcomeFailed {
				t.Fatalf("1st Outcome = %q, want %q", res1.Outcome, OutcomeFailed)
			}
			h.srv.mu.Lock()
			refreshes := h.srv.refreshCalls
			h.srv.mu.Unlock()
			if refreshes != 0 {
				t.Fatalf("refreshCalls = %d after auth failure, want 0", refreshes)
			}
			alerts := h.alerts.Alerts()
			if len(alerts) != 1 || alerts[0].Key != tc.wantAlertKey || alerts[0].Action == "" {
				t.Fatalf("alerts after 1st failure = %+v, want 1 actionable alert with key %q", alerts, tc.wantAlertKey)
			}

			// 2nd identical failure: duplicate alert is suppressed.
			h.clk.Advance(5 * time.Minute)
			r2 := h.newRunner(t, nil)
			res2, err2 := r2.Run(t.Context())
			if !errors.Is(err2, tc.wantErr) {
				t.Fatalf("2nd Run error = %v, want %v", err2, tc.wantErr)
			}
			if res2.Outcome != OutcomeFailed {
				t.Fatalf("2nd Outcome = %q, want %q", res2.Outcome, OutcomeFailed)
			}
			if h.alerts.Count() != 1 {
				t.Fatalf("alertCount = %d after repeat failure, want 1 (deduped)", h.alerts.Count())
			}

			// Recovery: flip server back to normal and succeed.
			h.clk.Advance(5 * time.Minute)
			h.srv.SetSignInBehavior(signInNormal)
			r3 := h.newRunner(t, nil)
			res3, err3 := r3.Run(t.Context())
			if err3 != nil {
				t.Fatalf("recovery Run error: %v", err3)
			}
			if res3.Outcome != OutcomeAcknowledged {
				t.Fatalf("recovery Outcome = %q, want %q", res3.Outcome, OutcomeAcknowledged)
			}

			// Next Tokyo date: expire session and trigger the same failure -> alert fires again.
			h.clk.Advance(24 * time.Hour)
			h.srv.ClearSessions()
			h.srv.SetSignInBehavior(tc.signInBehavior)

			r4 := h.newRunner(t, nil)
			res4, err4 := r4.Run(t.Context())
			if !errors.Is(err4, tc.wantErr) {
				t.Fatalf("post-recovery Run error = %v, want %v", err4, tc.wantErr)
			}
			if res4.Outcome != OutcomeFailed {
				t.Fatalf("post-recovery Outcome = %q, want %q", res4.Outcome, OutcomeFailed)
			}
			if h.alerts.Count() != 2 {
				t.Fatalf("alertCount = %d after recovery + new failure, want 2", h.alerts.Count())
			}
		})
	}
}

// Acceptance Row 5: Service accepts a refresh and rejects generic 200 OK.
func TestAcceptance_ServiceAcceptsRefreshAndRejectsGeneric200(t *testing.T) {
	t.Parallel()

	t.Run("AcceptedWhileAccountsUpdating", func(t *testing.T) {
		t.Parallel()

		h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		h.srv.SetRefreshBehavior(refreshUpdating200)

		r := h.newRunner(t, nil)
		res, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("Run error: %v", err)
		}
		if res.Outcome != OutcomeAcknowledged || res.AckSummary != "updating" {
			t.Fatalf("Run result = %+v, want OutcomeAcknowledged with AckSummary=%q", res, "updating")
		}
		rec, loadErr := h.store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if rec == nil || rec.Status != state.StatusAcknowledged {
			t.Fatalf("persisted RefreshRecord = %+v, want StatusAcknowledged", rec)
		}
	})

	t.Run("GenericHTTP200Rejected", func(t *testing.T) {
		t.Parallel()

		h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		h.srv.SetRefreshBehavior(refreshGeneric200HTML)

		r := h.newRunner(t, nil)
		res, err := r.Run(t.Context())
		if !errors.Is(err, mfclient.ErrUnacknowledgedRefresh) || !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("Run error = %v, want ErrUnacknowledgedRefresh wrapped with ErrOutcomeUnknown", err)
		}
		if res.Outcome != OutcomeBlockedUnknown {
			t.Fatalf("Outcome = %q, want %q", res.Outcome, OutcomeBlockedUnknown)
		}
		rec, loadErr := h.store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if rec == nil || rec.Status != state.StatusOutcomeUnknown {
			t.Fatalf("persisted RefreshRecord = %+v, want StatusOutcomeUnknown (not acknowledged)", rec)
		}
	})
}

// Acceptance Row 6: Connection drops after submission, or the NAS restarts mid-request.
func TestAcceptance_ConnectionDropOrRestartMidRequest(t *testing.T) {
	t.Parallel()

	t.Run("ConnectionDropAfterSubmission", func(t *testing.T) {
		t.Parallel()

		h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		h.srv.SetRefreshBehavior(refreshHijackDrop)

		r1 := h.newRunner(t, nil)
		res1, err1 := r1.Run(t.Context())
		if !errors.Is(err1, ErrOutcomeUnknown) || !errors.Is(err1, mfclient.ErrTransportInterrupted) {
			t.Fatalf("1st Run error = %v, want ErrOutcomeUnknown and ErrTransportInterrupted", err1)
		}
		if res1.Outcome != OutcomeBlockedUnknown {
			t.Fatalf("1st Outcome = %q, want %q", res1.Outcome, OutcomeBlockedUnknown)
		}

		rec, loadErr := h.store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if rec == nil || rec.Status != state.StatusOutcomeUnknown {
			t.Fatalf("persisted RefreshRecord = %+v, want StatusOutcomeUnknown", rec)
		}
		if h.alerts.Count() != 1 {
			t.Fatalf("alertCount = %d, want 1", h.alerts.Count())
		}

		// Second run on the same Tokyo date refuses to resend and suppresses duplicate alert.
		h.clk.Advance(10 * time.Minute)
		h.srv.SetRefreshBehavior(refreshAccepted202)
		r2 := h.newRunner(t, nil)
		res2, err2 := r2.Run(t.Context())
		if !errors.Is(err2, ErrOutcomeUnknown) {
			t.Fatalf("2nd Run error = %v, want ErrOutcomeUnknown", err2)
		}
		if res2.Outcome != OutcomeBlockedUnknown {
			t.Fatalf("2nd Outcome = %q, want %q", res2.Outcome, OutcomeBlockedUnknown)
		}
		h.srv.mu.Lock()
		refreshes := h.srv.refreshCalls
		h.srv.mu.Unlock()
		if refreshes != 1 {
			t.Fatalf("refreshCalls = %d, want 1 (no resend after outcome_unknown)", refreshes)
		}
		if h.alerts.Count() != 1 {
			t.Fatalf("alertCount = %d after 2nd run, want 1 (suppressed)", h.alerts.Count())
		}
	})

	t.Run("RestartMidRequest", func(t *testing.T) {
		t.Parallel()

		h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		today := clock.TokyoDate(h.clk.Now())
		if err := h.store.SaveRefreshRecord(state.RefreshRecord{
			TokyoDate:   today,
			Status:      state.StatusInFlight,
			AttemptedAt: h.clk.Now().Add(-time.Minute),
		}); err != nil {
			t.Fatalf("seed in_flight record: %v", err)
		}

		r := h.newRunner(t, nil)
		res, err := r.Run(t.Context())
		if !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("Run error = %v, want ErrOutcomeUnknown", err)
		}
		if res.Outcome != OutcomeBlockedUnknown {
			t.Fatalf("Outcome = %q, want %q", res.Outcome, OutcomeBlockedUnknown)
		}

		rec, loadErr := h.store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if rec == nil || rec.Status != state.StatusOutcomeUnknown {
			t.Fatalf("persisted RefreshRecord = %+v, want StatusOutcomeUnknown", rec)
		}
		if h.alerts.Count() != 1 {
			t.Fatalf("alertCount = %d, want 1", h.alerts.Count())
		}
		h.srv.mu.Lock()
		refreshes := h.srv.refreshCalls
		h.srv.mu.Unlock()
		if refreshes != 0 {
			t.Fatalf("refreshCalls = %d, want 0", refreshes)
		}
	})
}

// Acceptance Row 7: Two cron processes overlap.
func TestAcceptance_OverlappingCronProcessesAndSameDaySkip(t *testing.T) {
	t.Parallel()

	h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	entered := make(chan struct{}, 1)
	release := make(chan struct{})

	h.srv.mu.Lock()
	h.srv.refreshEntered = entered
	h.srv.refreshRelease = release
	h.srv.mu.Unlock()

	const seedVal = "saved-cookie-concurrency"
	h.srv.SetValidSession(seedVal)
	seedCookie(t, h, seedVal)

	type runOut struct {
		res Result
		err error
	}
	r1Done := make(chan runOut, 1)
	r1 := h.newRunner(t, nil)
	go func() {
		res, err := r1.Run(t.Context())
		r1Done <- runOut{res: res, err: err}
	}()

	<-entered

	// Concurrent Runner 2 exits cleanly with OutcomeSkippedLocked and sends 0 HTTP requests.
	h.srv.mu.Lock()
	reqsBeforeR2 := h.srv.totalRequests
	h.srv.mu.Unlock()

	r2 := h.newRunner(t, nil)
	res2, err2 := r2.Run(t.Context())
	if err2 != nil {
		t.Fatalf("Runner 2 unexpected error: %v", err2)
	}
	if res2.Outcome != OutcomeSkippedLocked {
		t.Fatalf("Runner 2 Outcome = %q, want %q", res2.Outcome, OutcomeSkippedLocked)
	}
	h.srv.mu.Lock()
	reqsAfterR2 := h.srv.totalRequests
	h.srv.mu.Unlock()
	if reqsAfterR2 != reqsBeforeR2 {
		t.Fatalf("Runner 2 made %d HTTP requests while locked, want 0", reqsAfterR2-reqsBeforeR2)
	}

	// Release Runner 1 -> succeeds.
	close(release)
	out1 := <-r1Done
	if out1.err != nil {
		t.Fatalf("Runner 1 unexpected error: %v", out1.err)
	}
	if out1.res.Outcome != OutcomeAcknowledged {
		t.Fatalf("Runner 1 Outcome = %q, want %q", out1.res.Outcome, OutcomeAcknowledged)
	}
	h.srv.mu.Lock()
	refreshesAfterR1 := h.srv.refreshCalls
	h.srv.mu.Unlock()
	if refreshesAfterR1 != 1 {
		t.Fatalf("refreshCalls after Runner 1 = %d, want 1", refreshesAfterR1)
	}

	// Runner 3 on the same Tokyo date skips.
	h.clk.Advance(time.Hour)
	r3 := h.newRunner(t, nil)
	res3, err3 := r3.Run(t.Context())
	if err3 != nil {
		t.Fatalf("Runner 3 unexpected error: %v", err3)
	}
	if res3.Outcome != OutcomeSkippedAlreadyAcknowledged {
		t.Fatalf("Runner 3 Outcome = %q, want %q", res3.Outcome, OutcomeSkippedAlreadyAcknowledged)
	}
	h.srv.mu.Lock()
	refreshesAfterR3 := h.srv.refreshCalls
	h.srv.mu.Unlock()
	if refreshesAfterR3 != 1 {
		t.Fatalf("refreshCalls after Runner 3 = %d, want 1", refreshesAfterR3)
	}

	// Next Tokyo date: Runner 4 submits.
	h.clk.Advance(24 * time.Hour)
	h.srv.mu.Lock()
	h.srv.refreshEntered = nil
	h.srv.refreshRelease = nil
	h.srv.mu.Unlock()

	r4 := h.newRunner(t, nil)
	res4, err4 := r4.Run(t.Context())
	if err4 != nil {
		t.Fatalf("Runner 4 unexpected error: %v", err4)
	}
	if res4.Outcome != OutcomeAcknowledged {
		t.Fatalf("Runner 4 Outcome = %q, want %q", res4.Outcome, OutcomeAcknowledged)
	}
	h.srv.mu.Lock()
	refreshesAfterR4 := h.srv.refreshCalls
	h.srv.mu.Unlock()
	if refreshesAfterR4 != 2 {
		t.Fatalf("refreshCalls after Runner 4 = %d, want 2", refreshesAfterR4)
	}
}

// Acceptance Row 8: Error response echoes credentials & interrupted cookie write.
func TestAcceptance_CredentialEchoRedactionAndInterruptedCookieWrite(t *testing.T) {
	t.Parallel()

	t.Run("CredentialEchoRedaction", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
		h := newAcceptanceHarness(t, start)
		const sessionSecret = "mf-secret-session-cookie-554433"
		h.srv.mu.Lock()
		h.srv.nextSignInCookie = sessionSecret
		h.srv.mu.Unlock()
		h.srv.SetRefreshBehavior(refreshEchoSecrets500)

		totpCode, err := totp.Generate(testTOTPSeed, start)
		if err != nil {
			t.Fatalf("totp.Generate: %v", err)
		}

		r := h.newRunner(t, nil)
		res, runErr := r.Run(t.Context())
		if runErr == nil {
			t.Fatal("expected error from 500 echo response, got nil")
		}
		if res.Outcome != OutcomeBlockedUnknown {
			t.Fatalf("Outcome = %q, want %q", res.Outcome, OutcomeBlockedUnknown)
		}

		h.srv.mu.Lock()
		issuedCookie := h.srv.lastIssuedCookie
		h.srv.mu.Unlock()
		if issuedCookie == "" {
			t.Fatal("expected server to issue a session cookie during sign-in")
		}

		// Also exercise the wired slog redaction handler and DedupNotifier directly with echoed header/body text.
		echoed := fmt.Sprintf("Set-Cookie: %s=%s\npassword=%s seed=%s totp=%s cookie=%s",
			cookieName, issuedCookie, testPassword, testTOTPSeed, totpCode, issuedCookie)
		h.logger.ErrorContext(t.Context(), "refresh failed",
			slog.Any("error", h.scrubber.ScrubError(fmt.Errorf("%w: %s", runErr, echoed))),
			slog.String("server_echo", echoed),
		)

		secrets := []string{
			testPassword,
			testTOTPSeed,
			totpCode,
			issuedCookie,
			sessionSecret,
		}

		assertNoSecrets := func(label, haystack string) {
			t.Helper()
			for _, secret := range secrets {
				if strings.Contains(haystack, secret) {
					t.Fatalf("%s leaked secret %q in %q", label, secret, haystack)
				}
			}
		}

		assertNoSecrets("err.Error()", runErr.Error())
		assertNoSecrets("slog output", h.logBuf.String())

		for i, a := range h.alerts.Alerts() {
			assertNoSecrets(fmt.Sprintf("alert[%d].Key", i), a.Key)
			assertNoSecrets(fmt.Sprintf("alert[%d].Severity", i), a.Severity)
			assertNoSecrets(fmt.Sprintf("alert[%d].Title", i), a.Title)
			assertNoSecrets(fmt.Sprintf("alert[%d].Message", i), a.Message)
			assertNoSecrets(fmt.Sprintf("alert[%d].Action", i), a.Action)
		}

		refreshBytes, err := os.ReadFile(filepath.Join(h.dir, "refresh-state.json"))
		if err != nil {
			t.Fatalf("read refresh-state.json: %v", err)
		}
		assertNoSecrets("refresh-state.json", string(refreshBytes))

		alertBytes, err := os.ReadFile(filepath.Join(h.dir, "alert-state.json"))
		if err != nil {
			t.Fatalf("read alert-state.json: %v", err)
		}
		assertNoSecrets("alert-state.json", string(alertBytes))
	})

	t.Run("InterruptedCookieWrite", func(t *testing.T) {
		t.Parallel()

		h := newAcceptanceHarness(t, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		const origCookie = "original-cookie-value"
		const rotatedCookie = "rotated-cookie-should-not-commit"

		h.srv.SetValidSession(origCookie)
		h.srv.SetRotateCookieOnRefresh(rotatedCookie)
		seedCookie(t, h, origCookie)

		cookiesPath := h.store.Cookies().Path()
		infoBefore, err := os.Stat(cookiesPath)
		if err != nil {
			t.Fatalf("stat initial cookies.json: %v", err)
		}
		if infoBefore.Mode().Perm() != state.FileMode {
			t.Fatalf("initial cookies.json perm = %04o, want %04o", infoBefore.Mode().Perm(), state.FileMode)
		}

		hookErr := errors.New("simulated crash before cookie rename")
		hookStore := state.NewStoreWithHooks(h.dir, &state.WriteHooks{
			BeforeRename: func(_, targetPath string) error {
				if filepath.Base(targetPath) == "cookies.json" {
					return hookErr
				}
				return nil
			},
		})

		r := h.newRunner(t, hookStore)
		res, runErr := r.Run(t.Context())
		if !errors.Is(runErr, hookErr) {
			t.Fatalf("Run error = %v, want %v", runErr, hookErr)
		}
		if res.Outcome != OutcomeFailed {
			t.Fatalf("Outcome = %q, want %q", res.Outcome, OutcomeFailed)
		}

		// Original cookies.json remains intact, readable, and 0600, with no leftover .tmp-* files.
		infoAfter, err := os.Stat(cookiesPath)
		if err != nil {
			t.Fatalf("stat cookies.json after interrupted save: %v", err)
		}
		if infoAfter.Mode().Perm() != state.FileMode {
			t.Fatalf("cookies.json perm after interrupted save = %04o, want %04o", infoAfter.Mode().Perm(), state.FileMode)
		}

		loaded, err := h.store.Cookies().Load()
		if err != nil {
			t.Fatalf("Cookies().Load after interrupted save: %v", err)
		}
		if len(loaded) != 1 || loaded[0].Value != origCookie {
			t.Fatalf("loaded cookies after interrupted save = %+v, want original %q", loaded, origCookie)
		}

		entries, err := os.ReadDir(h.dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		for _, entry := range entries {
			if strings.Contains(entry.Name(), ".tmp-") {
				t.Fatalf("leftover temp file found in state dir: %s", entry.Name())
			}
		}
	})
}

func TestAcceptance_AmbiguousRefreshRedirects307And308BlockSameDayRerun(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		behavior refreshBehavior
	}{
		{name: "307TemporaryRedirect", behavior: refreshRedirect307},
		{name: "308PermanentRedirect", behavior: refreshRedirect308},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
			h := newAcceptanceHarness(t, start)
			const initialCookie = "saved-cookie-ambiguous-redirect"
			h.srv.SetValidSession(initialCookie)
			h.srv.SetRefreshBehavior(tc.behavior)
			seedCookie(t, h, initialCookie)

			r1 := h.newRunner(t, nil)
			res1, err1 := r1.Run(t.Context())
			if !errors.Is(err1, ErrOutcomeUnknown) {
				t.Fatalf("1st Run error = %v, want %v", err1, ErrOutcomeUnknown)
			}
			if !errors.Is(err1, mfclient.ErrUnacknowledgedRefresh) {
				t.Fatalf("1st Run error = %v, want wrapped %v", err1, mfclient.ErrUnacknowledgedRefresh)
			}
			if res1.Outcome != OutcomeBlockedUnknown {
				t.Fatalf("1st Run Outcome = %q, want %q", res1.Outcome, OutcomeBlockedUnknown)
			}

			h.srv.mu.Lock()
			postsAfterR1 := h.srv.postCalls
			pathsAfterR1 := append([]string(nil), h.srv.refreshPostPaths...)
			h.srv.mu.Unlock()
			if postsAfterR1 != 1 {
				t.Fatalf("postCalls after 1st Run = %d, want 1", postsAfterR1)
			}
			if len(pathsAfterR1) != 1 || pathsAfterR1[0] != "/faggregation_queue2" {
				t.Fatalf("refreshPostPaths after 1st Run = %v, want [/faggregation_queue2]", pathsAfterR1)
			}

			rec, loadErr := h.store.LoadRefreshRecord()
			if loadErr != nil {
				t.Fatalf("LoadRefreshRecord: %v", loadErr)
			}
			if rec == nil || rec.Status != state.StatusOutcomeUnknown {
				t.Fatalf("persisted record = %+v, want StatusOutcomeUnknown", rec)
			}
			if rec.LastErrorCategory != "unacknowledged_refresh" {
				t.Fatalf("LastErrorCategory = %q, want %q", rec.LastErrorCategory, "unacknowledged_refresh")
			}

			// Same-day rerun stays blocked and sends 0 additional POSTs.
			h.clk.Advance(time.Hour)
			r2 := h.newRunner(t, nil)
			res2, err2 := r2.Run(t.Context())
			if !errors.Is(err2, ErrOutcomeUnknown) {
				t.Fatalf("2nd Run error = %v, want %v", err2, ErrOutcomeUnknown)
			}
			if res2.Outcome != OutcomeBlockedUnknown {
				t.Fatalf("2nd Run Outcome = %q, want %q", res2.Outcome, OutcomeBlockedUnknown)
			}

			h.srv.mu.Lock()
			postsAfterR2 := h.srv.postCalls
			pathsAfterR2 := append([]string(nil), h.srv.refreshPostPaths...)
			h.srv.mu.Unlock()
			if postsAfterR2 != 1 {
				t.Fatalf("postCalls after 2nd Run = %d, want 1", postsAfterR2)
			}
			if len(pathsAfterR2) != 1 {
				t.Fatalf("refreshPostPaths after 2nd Run = %v, want length 1", pathsAfterR2)
			}
		})
	}
}

func TestAcceptance_RefreshSignInRedirectTriggersSingleReauthRetry(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newAcceptanceHarness(t, start)
	const initialCookie = "saved-cookie-expires-after-verify"
	h.srv.SetValidSession(initialCookie)
	h.srv.mu.Lock()
	h.srv.onVerifySuccess = func(cookieVal string) {
		if cookieVal == initialCookie {
			h.srv.ClearSessions()
		}
	}
	h.srv.mu.Unlock()
	seedCookie(t, h, initialCookie)

	r1 := h.newRunner(t, nil)
	res1, err1 := r1.Run(t.Context())
	if err1 != nil {
		t.Fatalf("1st Run error = %v, want nil", err1)
	}
	if res1.Outcome != OutcomeAcknowledged || !res1.Reauthenticated {
		t.Fatalf("1st Run result = %+v, want OutcomeAcknowledged with Reauthenticated=true", res1)
	}

	h.srv.mu.Lock()
	verifies := h.srv.verifyCalls
	signInGets := h.srv.signInGetCalls
	pwPosts := h.srv.passwordPostCalls
	totpPosts := h.srv.totpPostCalls
	refreshes := h.srv.refreshCalls
	postsAfterR1 := h.srv.postCalls
	pathsAfterR1 := append([]string(nil), h.srv.refreshPostPaths...)
	h.srv.mu.Unlock()

	if verifies != 2 {
		t.Fatalf("verifyCalls = %d, want 2", verifies)
	}
	if signInGets != 1 || pwPosts != 1 || totpPosts != 1 {
		t.Fatalf("sign-in calls = (get=%d pw=%d totp=%d), want (1, 1, 1)", signInGets, pwPosts, totpPosts)
	}
	if refreshes != 1 {
		t.Fatalf("successful refreshCalls = %d, want 1", refreshes)
	}
	if len(pathsAfterR1) != 2 || pathsAfterR1[0] != "/faggregation_queue2" || pathsAfterR1[1] != "/faggregation_queue2" {
		t.Fatalf("refreshPostPaths = %v, want two POSTs to /faggregation_queue2", pathsAfterR1)
	}

	// Same-day rerun skips with no additional POSTs.
	h.clk.Advance(time.Hour)
	r2 := h.newRunner(t, nil)
	res2, err2 := r2.Run(t.Context())
	if err2 != nil {
		t.Fatalf("2nd Run error = %v, want nil", err2)
	}
	if res2.Outcome != OutcomeSkippedAlreadyAcknowledged {
		t.Fatalf("2nd Run Outcome = %q, want %q", res2.Outcome, OutcomeSkippedAlreadyAcknowledged)
	}

	h.srv.mu.Lock()
	postsAfterR2 := h.srv.postCalls
	pathsAfterR2 := append([]string(nil), h.srv.refreshPostPaths...)
	h.srv.mu.Unlock()
	if postsAfterR2 != postsAfterR1 {
		t.Fatalf("postCalls after 2nd Run = %d, want %d (no additional POSTs)", postsAfterR2, postsAfterR1)
	}
	if len(pathsAfterR2) != len(pathsAfterR1) {
		t.Fatalf("refreshPostPaths after 2nd Run = %v, want length %d", pathsAfterR2, len(pathsAfterR1))
	}
}

func TestAcceptance_Ambiguous307ToUnrelatedPathOnIDOriginBlocksSameDayRerun(t *testing.T) {
	t.Parallel()

	var idHits atomic.Int32
	idSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idHits.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(idSrv.Close)

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newAcceptanceHarness(t, start)
	h.idBaseURL = idSrv.URL
	h.httpClient = newDualTLSClient(h.srv.srv, idSrv)

	const initialCookie = "saved-cookie-id-unrelated-307"
	h.srv.SetValidSession(initialCookie)
	h.srv.SetRefreshBehavior(refreshRedirect307)
	h.srv.mu.Lock()
	h.srv.refreshRedirectLocation = idSrv.URL + "/maintenance"
	h.srv.mu.Unlock()
	seedCookie(t, h, initialCookie)

	r1 := h.newRunner(t, nil)
	res1, err1 := r1.Run(t.Context())
	if !errors.Is(err1, ErrOutcomeUnknown) {
		t.Fatalf("1st Run error = %v, want %v", err1, ErrOutcomeUnknown)
	}
	if !errors.Is(err1, mfclient.ErrUnacknowledgedRefresh) {
		t.Fatalf("1st Run error = %v, want wrapped %v", err1, mfclient.ErrUnacknowledgedRefresh)
	}
	if res1.Outcome != OutcomeBlockedUnknown {
		t.Fatalf("1st Run Outcome = %q, want %q", res1.Outcome, OutcomeBlockedUnknown)
	}

	h.srv.mu.Lock()
	postsAfterR1 := h.srv.postCalls
	signInGets := h.srv.signInGetCalls
	h.srv.mu.Unlock()
	if postsAfterR1 != 1 {
		t.Fatalf("postCalls after 1st Run = %d, want 1", postsAfterR1)
	}
	if signInGets != 0 {
		t.Fatalf("signInGetCalls = %d, want 0", signInGets)
	}
	if idHits.Load() != 0 {
		t.Fatalf("idHits = %d, want 0", idHits.Load())
	}

	rec, loadErr := h.store.LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord: %v", loadErr)
	}
	if rec == nil || rec.Status != state.StatusOutcomeUnknown {
		t.Fatalf("persisted record = %+v, want StatusOutcomeUnknown", rec)
	}
	if rec.LastErrorCategory != "unacknowledged_refresh" {
		t.Fatalf("LastErrorCategory = %q, want %q", rec.LastErrorCategory, "unacknowledged_refresh")
	}

	// Same-day rerun stays blocked and sends 0 additional POSTs.
	h.clk.Advance(time.Hour)
	r2 := h.newRunner(t, nil)
	res2, err2 := r2.Run(t.Context())
	if !errors.Is(err2, ErrOutcomeUnknown) {
		t.Fatalf("2nd Run error = %v, want %v", err2, ErrOutcomeUnknown)
	}
	if res2.Outcome != OutcomeBlockedUnknown {
		t.Fatalf("2nd Run Outcome = %q, want %q", res2.Outcome, OutcomeBlockedUnknown)
	}

	h.srv.mu.Lock()
	postsAfterR2 := h.srv.postCalls
	h.srv.mu.Unlock()
	if postsAfterR2 != 1 {
		t.Fatalf("postCalls after 2nd Run = %d, want 1", postsAfterR2)
	}
	if idHits.Load() != 0 {
		t.Fatalf("idHits after 2nd Run = %d, want 0", idHits.Load())
	}
}

func TestAcceptance_QueuedJSONWithLoginMessageAcknowledgedWithoutReauth(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newAcceptanceHarness(t, start)
	const initialCookie = "saved-cookie-queued-login-msg"
	h.srv.SetValidSession(initialCookie)
	h.srv.SetRefreshBehavior(refreshQueued200WithLoginMessage)
	seedCookie(t, h, initialCookie)

	r := h.newRunner(t, nil)
	res, err := r.Run(t.Context())
	if err != nil {
		t.Fatalf("Run error = %v, want nil", err)
	}
	if res.Outcome != OutcomeAcknowledged {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, OutcomeAcknowledged)
	}
	if res.Reauthenticated {
		t.Fatal("Reauthenticated = true, want false")
	}
	if res.AckSummary != "queued" {
		t.Fatalf("AckSummary = %q, want %q", res.AckSummary, "queued")
	}

	h.srv.mu.Lock()
	refreshes := h.srv.refreshCalls
	posts := h.srv.postCalls
	signInGets := h.srv.signInGetCalls
	pwPosts := h.srv.passwordPostCalls
	totpPosts := h.srv.totpPostCalls
	h.srv.mu.Unlock()

	if refreshes != 1 || posts != 1 {
		t.Fatalf("refreshes=%d posts=%d, want (1, 1)", refreshes, posts)
	}
	if signInGets != 0 || pwPosts != 0 || totpPosts != 0 {
		t.Fatalf("unexpected reauthentication requests: get=%d pw=%d totp=%d", signInGets, pwPosts, totpPosts)
	}
	if h.creds.emailCalls.Load() != 0 || h.creds.passwordCalls.Load() != 0 || h.creds.totpCalls.Load() != 0 {
		t.Fatalf("unexpected credential reads: email=%d pw=%d totp=%d",
			h.creds.emailCalls.Load(), h.creds.passwordCalls.Load(), h.creds.totpCalls.Load())
	}

	rec, loadErr := h.store.LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord: %v", loadErr)
	}
	if rec == nil || rec.Status != state.StatusAcknowledged || rec.AckSummary != "queued" {
		t.Fatalf("persisted record = %+v, want StatusAcknowledged with AckSummary=queued", rec)
	}
}

func TestAcceptance_AmbiguousSupportLoginRedirectAndHTMLNoticeBlockSameDayRerun(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name             string
		behavior         refreshBehavior
		redirectLocation string
	}{
		{
			name:             "307ToSupportLoginHistory",
			behavior:         refreshRedirect307,
			redirectLocation: "/support/login/history",
		},
		{
			name:     "200HTMLNoticeBankLoginUnavailable",
			behavior: refreshHTMLNoticeBankLogin200,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
			h := newAcceptanceHarness(t, start)
			const initialCookie = "saved-cookie-ambiguous-classification"
			h.srv.SetValidSession(initialCookie)
			h.srv.SetRefreshBehavior(tc.behavior)
			if tc.redirectLocation != "" {
				h.srv.mu.Lock()
				h.srv.refreshRedirectLocation = tc.redirectLocation
				h.srv.mu.Unlock()
			}
			seedCookie(t, h, initialCookie)

			r1 := h.newRunner(t, nil)
			res1, err1 := r1.Run(t.Context())
			if !errors.Is(err1, ErrOutcomeUnknown) {
				t.Fatalf("1st Run error = %v, want %v", err1, ErrOutcomeUnknown)
			}
			if !errors.Is(err1, mfclient.ErrUnacknowledgedRefresh) {
				t.Fatalf("1st Run error = %v, want wrapped %v", err1, mfclient.ErrUnacknowledgedRefresh)
			}
			if res1.Outcome != OutcomeBlockedUnknown {
				t.Fatalf("1st Run Outcome = %q, want %q", res1.Outcome, OutcomeBlockedUnknown)
			}

			h.srv.mu.Lock()
			postsAfterR1 := h.srv.postCalls
			signInGets := h.srv.signInGetCalls
			h.srv.mu.Unlock()
			if postsAfterR1 != 1 {
				t.Fatalf("postCalls after 1st Run = %d, want 1", postsAfterR1)
			}
			if signInGets != 0 {
				t.Fatalf("signInGetCalls = %d, want 0", signInGets)
			}

			rec, loadErr := h.store.LoadRefreshRecord()
			if loadErr != nil {
				t.Fatalf("LoadRefreshRecord: %v", loadErr)
			}
			if rec == nil || rec.Status != state.StatusOutcomeUnknown {
				t.Fatalf("persisted record = %+v, want StatusOutcomeUnknown", rec)
			}
			if rec.LastErrorCategory != "unacknowledged_refresh" {
				t.Fatalf("LastErrorCategory = %q, want %q", rec.LastErrorCategory, "unacknowledged_refresh")
			}

			// Same-day rerun stays blocked and sends 0 additional POSTs.
			h.clk.Advance(time.Hour)
			r2 := h.newRunner(t, nil)
			res2, err2 := r2.Run(t.Context())
			if !errors.Is(err2, ErrOutcomeUnknown) {
				t.Fatalf("2nd Run error = %v, want %v", err2, ErrOutcomeUnknown)
			}
			if res2.Outcome != OutcomeBlockedUnknown {
				t.Fatalf("2nd Run Outcome = %q, want %q", res2.Outcome, OutcomeBlockedUnknown)
			}

			h.srv.mu.Lock()
			postsAfterR2 := h.srv.postCalls
			h.srv.mu.Unlock()
			if postsAfterR2 != 1 {
				t.Fatalf("postCalls after 2nd Run = %d, want 1", postsAfterR2)
			}
		})
	}
}

func TestAcceptance_Challenge202NeverRecordsAcknowledgement(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newAcceptanceHarness(t, start)
	const initialCookie = "saved-cookie-challenge-202"
	h.srv.SetValidSession(initialCookie)
	h.srv.SetRefreshBehavior(refreshChallenge202)
	seedCookie(t, h, initialCookie)

	r := h.newRunner(t, nil)
	res, err := r.Run(t.Context())
	if !errors.Is(err, mfclient.ErrInteractiveChallenge) {
		t.Fatalf("Run error = %v, want %v", err, mfclient.ErrInteractiveChallenge)
	}
	if res.Outcome != OutcomeFailed {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, OutcomeFailed)
	}

	h.srv.mu.Lock()
	posts := h.srv.postCalls
	signInGets := h.srv.signInGetCalls
	h.srv.mu.Unlock()
	if posts != 1 {
		t.Fatalf("postCalls = %d, want 1", posts)
	}
	if signInGets != 0 {
		t.Fatalf("signInGetCalls = %d, want 0", signInGets)
	}

	rec, loadErr := h.store.LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord: %v", loadErr)
	}
	if rec != nil {
		t.Fatalf("expected no refresh record persisted on 202 challenge, got %+v", rec)
	}

	alerts := h.alerts.Alerts()
	if len(alerts) != 1 || alerts[0].Key != "auth_interactive_challenge" {
		t.Fatalf("alerts = %+v, want single auth_interactive_challenge alert", alerts)
	}
}

func TestAcceptance_ProxyBaseURLSignInRedirectTriggersSingleReauthRetry(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newAcceptanceHarness(t, start)
	h.basePath = "/proxy"
	const initialCookie = "saved-cookie-proxy-expires-after-verify"
	h.srv.mu.Lock()
	h.srv.basePath = "/proxy"
	h.srv.onVerifySuccess = func(cookieVal string) {
		if cookieVal == initialCookie {
			h.srv.ClearSessions()
		}
	}
	h.srv.mu.Unlock()
	h.srv.SetValidSession(initialCookie)
	seedCookie(t, h, initialCookie)

	r1 := h.newRunner(t, nil)
	res1, err1 := r1.Run(t.Context())
	if err1 != nil {
		t.Fatalf("1st Run error = %v, want nil", err1)
	}
	if res1.Outcome != OutcomeAcknowledged || !res1.Reauthenticated {
		t.Fatalf("1st Run result = %+v, want OutcomeAcknowledged with Reauthenticated=true", res1)
	}

	h.srv.mu.Lock()
	verifies := h.srv.verifyCalls
	signInGets := h.srv.signInGetCalls
	pwPosts := h.srv.passwordPostCalls
	totpPosts := h.srv.totpPostCalls
	refreshes := h.srv.refreshCalls
	postsAfterR1 := h.srv.postCalls
	pathsAfterR1 := append([]string(nil), h.srv.refreshPostPaths...)
	h.srv.mu.Unlock()

	if verifies != 2 {
		t.Fatalf("verifyCalls = %d, want 2", verifies)
	}
	if signInGets != 1 || pwPosts != 1 || totpPosts != 1 {
		t.Fatalf("sign-in calls = (get=%d pw=%d totp=%d), want (1, 1, 1)", signInGets, pwPosts, totpPosts)
	}
	if refreshes != 1 {
		t.Fatalf("successful refreshCalls = %d, want 1", refreshes)
	}
	if len(pathsAfterR1) != 2 || pathsAfterR1[0] != "/proxy/faggregation_queue2" || pathsAfterR1[1] != "/proxy/faggregation_queue2" {
		t.Fatalf("refreshPostPaths = %v, want two POSTs to /proxy/faggregation_queue2", pathsAfterR1)
	}

	// Same-day rerun skips with no additional POSTs.
	h.clk.Advance(time.Hour)
	r2 := h.newRunner(t, nil)
	res2, err2 := r2.Run(t.Context())
	if err2 != nil {
		t.Fatalf("2nd Run error = %v, want nil", err2)
	}
	if res2.Outcome != OutcomeSkippedAlreadyAcknowledged {
		t.Fatalf("2nd Run Outcome = %q, want %q", res2.Outcome, OutcomeSkippedAlreadyAcknowledged)
	}

	h.srv.mu.Lock()
	postsAfterR2 := h.srv.postCalls
	h.srv.mu.Unlock()
	if postsAfterR2 != postsAfterR1 {
		t.Fatalf("postCalls after 2nd Run = %d, want %d", postsAfterR2, postsAfterR1)
	}
}

func TestAcceptance_RelativeSignInFormActionFromRefreshBlocksSameDayRerun(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newAcceptanceHarness(t, start)
	const initialCookie = "saved-cookie-relative-form-action"
	h.srv.SetValidSession(initialCookie)
	h.srv.SetRefreshBehavior(refreshRelativeSignInForm200)
	seedCookie(t, h, initialCookie)

	r1 := h.newRunner(t, nil)
	res1, err1 := r1.Run(t.Context())
	if !errors.Is(err1, ErrOutcomeUnknown) {
		t.Fatalf("1st Run error = %v, want %v", err1, ErrOutcomeUnknown)
	}
	if !errors.Is(err1, mfclient.ErrUnacknowledgedRefresh) {
		t.Fatalf("1st Run error = %v, want wrapped %v", err1, mfclient.ErrUnacknowledgedRefresh)
	}
	if res1.Outcome != OutcomeBlockedUnknown {
		t.Fatalf("1st Run Outcome = %q, want %q", res1.Outcome, OutcomeBlockedUnknown)
	}

	h.srv.mu.Lock()
	postsAfterR1 := h.srv.postCalls
	signInGets := h.srv.signInGetCalls
	pwPosts := h.srv.passwordPostCalls
	totpPosts := h.srv.totpPostCalls
	h.srv.mu.Unlock()

	if postsAfterR1 != 1 {
		t.Fatalf("postCalls after 1st Run = %d, want 1", postsAfterR1)
	}
	if signInGets != 0 || pwPosts != 0 || totpPosts != 0 {
		t.Fatalf("unexpected reauthentication requests: get=%d pw=%d totp=%d", signInGets, pwPosts, totpPosts)
	}

	rec, loadErr := h.store.LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord: %v", loadErr)
	}
	if rec == nil || rec.Status != state.StatusOutcomeUnknown {
		t.Fatalf("persisted record = %+v, want StatusOutcomeUnknown", rec)
	}
	if rec.LastErrorCategory != "unacknowledged_refresh" {
		t.Fatalf("LastErrorCategory = %q, want %q", rec.LastErrorCategory, "unacknowledged_refresh")
	}

	// Same-day rerun stays blocked and sends 0 additional POSTs.
	h.clk.Advance(time.Hour)
	r2 := h.newRunner(t, nil)
	res2, err2 := r2.Run(t.Context())
	if !errors.Is(err2, ErrOutcomeUnknown) {
		t.Fatalf("2nd Run error = %v, want %v", err2, ErrOutcomeUnknown)
	}
	if res2.Outcome != OutcomeBlockedUnknown {
		t.Fatalf("2nd Run Outcome = %q, want %q", res2.Outcome, OutcomeBlockedUnknown)
	}

	h.srv.mu.Lock()
	postsAfterR2 := h.srv.postCalls
	h.srv.mu.Unlock()
	if postsAfterR2 != 1 {
		t.Fatalf("postCalls after 2nd Run = %d, want 1", postsAfterR2)
	}
}

func TestAcceptance_Gateway502MentioningCAPTCHABlocksSameDayRerun(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newAcceptanceHarness(t, start)
	const initialCookie = "saved-cookie-gateway-502-captcha"
	h.srv.SetValidSession(initialCookie)
	h.srv.SetRefreshBehavior(refreshGatewayCAPTCHA502)
	seedCookie(t, h, initialCookie)

	r1 := h.newRunner(t, nil)
	res1, err1 := r1.Run(t.Context())
	if !errors.Is(err1, ErrOutcomeUnknown) {
		t.Fatalf("1st Run error = %v, want %v", err1, ErrOutcomeUnknown)
	}
	if !errors.Is(err1, mfclient.ErrUnacknowledgedRefresh) {
		t.Fatalf("1st Run error = %v, want wrapped %v", err1, mfclient.ErrUnacknowledgedRefresh)
	}
	if errors.Is(err1, mfclient.ErrInteractiveChallenge) {
		t.Fatalf("1st Run error = %v, should not wrap ErrInteractiveChallenge", err1)
	}
	if res1.Outcome != OutcomeBlockedUnknown {
		t.Fatalf("1st Run Outcome = %q, want %q", res1.Outcome, OutcomeBlockedUnknown)
	}

	h.srv.mu.Lock()
	postsAfterR1 := h.srv.postCalls
	h.srv.mu.Unlock()
	if postsAfterR1 != 1 {
		t.Fatalf("postCalls after 1st Run = %d, want 1", postsAfterR1)
	}

	rec, loadErr := h.store.LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord: %v", loadErr)
	}
	if rec == nil || rec.Status != state.StatusOutcomeUnknown {
		t.Fatalf("persisted record = %+v, want StatusOutcomeUnknown", rec)
	}
	if rec.LastErrorCategory != "unacknowledged_refresh" {
		t.Fatalf("LastErrorCategory = %q, want %q", rec.LastErrorCategory, "unacknowledged_refresh")
	}

	// Same-day rerun stays blocked and sends 0 additional POSTs.
	h.clk.Advance(time.Hour)
	r2 := h.newRunner(t, nil)
	res2, err2 := r2.Run(t.Context())
	if !errors.Is(err2, ErrOutcomeUnknown) {
		t.Fatalf("2nd Run error = %v, want %v", err2, ErrOutcomeUnknown)
	}
	if res2.Outcome != OutcomeBlockedUnknown {
		t.Fatalf("2nd Run Outcome = %q, want %q", res2.Outcome, OutcomeBlockedUnknown)
	}

	h.srv.mu.Lock()
	postsAfterR2 := h.srv.postCalls
	h.srv.mu.Unlock()
	if postsAfterR2 != 1 {
		t.Fatalf("postCalls after 2nd Run = %d, want 1", postsAfterR2)
	}
}

func TestAcceptance_VerifyRateLimit429DoesNotReauthOrRefresh(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	h := newAcceptanceHarness(t, start)
	const initialCookie = "saved-cookie-verify-429"
	h.srv.SetValidSession(initialCookie)
	h.srv.SetVerifyBehavior(verifyRateLimit429)
	seedCookie(t, h, initialCookie)

	r := h.newRunner(t, nil)
	res, err := r.Run(t.Context())
	if err == nil {
		t.Fatal("Run error = nil, want non-nil error on HTTP 429")
	}
	if errors.Is(err, mfclient.ErrSessionExpired) {
		t.Fatalf("Run error = %v, should not wrap ErrSessionExpired", err)
	}
	if res.Outcome != OutcomeFailed {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, OutcomeFailed)
	}

	h.srv.mu.Lock()
	verifies := h.srv.verifyCalls
	signInGets := h.srv.signInGetCalls
	pwPosts := h.srv.passwordPostCalls
	totpPosts := h.srv.totpPostCalls
	refreshes := h.srv.refreshCalls
	posts := h.srv.postCalls
	h.srv.mu.Unlock()

	if verifies != 1 {
		t.Fatalf("verifyCalls = %d, want 1", verifies)
	}
	if signInGets != 0 || pwPosts != 0 || totpPosts != 0 {
		t.Fatalf("unexpected sign-in requests: get=%d pw=%d totp=%d", signInGets, pwPosts, totpPosts)
	}
	if h.creds.emailCalls.Load() != 0 || h.creds.passwordCalls.Load() != 0 || h.creds.totpCalls.Load() != 0 {
		t.Fatalf("unexpected credential reads: email=%d pw=%d totp=%d",
			h.creds.emailCalls.Load(), h.creds.passwordCalls.Load(), h.creds.totpCalls.Load())
	}
	if refreshes != 0 || posts != 0 {
		t.Fatalf("unexpected refresh/POST requests: refreshes=%d posts=%d", refreshes, posts)
	}
}

func TestAcceptance_TokyoMidnightCrossingDuringSignInAndRetry(t *testing.T) {
	t.Parallel()

	t.Run("CrossesMidnightDuringInitialSignIn", func(t *testing.T) {
		t.Parallel()

		// 2026-12-08 14:59:55 UTC == 2026-12-08 23:59:55 JST.
		start := time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC)
		h := newAcceptanceHarness(t, start)
		h.srv.mu.Lock()
		h.srv.onPasswordSubmit = func() {
			h.clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
		}
		h.srv.mu.Unlock()

		r1 := h.newRunner(t, nil)
		res1, err1 := r1.Run(t.Context())
		if err1 != nil {
			t.Fatalf("1st Run error = %v, want nil", err1)
		}
		if res1.TokyoDate != "2026-12-09" || res1.Outcome != OutcomeAcknowledged || !res1.Reauthenticated {
			t.Fatalf("1st Run result = %+v, want OutcomeAcknowledged on 2026-12-09 with Reauthenticated=true", res1)
		}

		rec, err := h.store.LoadRefreshRecord()
		if err != nil {
			t.Fatalf("LoadRefreshRecord: %v", err)
		}
		if rec == nil || rec.TokyoDate != "2026-12-09" || rec.Status != state.StatusAcknowledged {
			t.Fatalf("saved RefreshRecord = %+v, want acknowledged for 2026-12-09", rec)
		}
		if gotAttemptDate := clock.TokyoDate(rec.AttemptedAt); gotAttemptDate != rec.TokyoDate {
			t.Fatalf("clock.TokyoDate(rec.AttemptedAt) = %q, want %q", gotAttemptDate, rec.TokyoDate)
		}

		h.srv.mu.Lock()
		refreshesAfterR1 := h.srv.refreshCalls
		refreshPostsAfterR1 := len(h.srv.refreshPostPaths)
		h.srv.mu.Unlock()
		if refreshesAfterR1 != 1 || refreshPostsAfterR1 != 1 {
			t.Fatalf("after 1st Run: refreshes=%d refreshPosts=%d, want (1, 1)", refreshesAfterR1, refreshPostsAfterR1)
		}

		// Second invocation on 2026-12-09 skips with 1 refresh POST total.
		h.clk.Advance(time.Minute)
		r2 := h.newRunner(t, nil)
		res2, err2 := r2.Run(t.Context())
		if err2 != nil {
			t.Fatalf("2nd Run error = %v, want nil", err2)
		}
		if res2.Outcome != OutcomeSkippedAlreadyAcknowledged || res2.TokyoDate != "2026-12-09" {
			t.Fatalf("2nd Run result = %+v, want OutcomeSkippedAlreadyAcknowledged on 2026-12-09", res2)
		}

		h.srv.mu.Lock()
		refreshesAfterR2 := h.srv.refreshCalls
		refreshPostsAfterR2 := len(h.srv.refreshPostPaths)
		h.srv.mu.Unlock()
		if refreshesAfterR2 != 1 || refreshPostsAfterR2 != 1 {
			t.Fatalf("after 2nd Run: refreshes=%d refreshPosts=%d, want (1, 1)", refreshesAfterR2, refreshPostsAfterR2)
		}
	})

	t.Run("CrossesMidnightDuringRetryReauth", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC)
		h := newAcceptanceHarness(t, start)
		const initialCookie = "saved-cookie-midnight-retry"
		h.srv.SetValidSession(initialCookie)
		h.srv.mu.Lock()
		h.srv.onVerifySuccess = func(cookieVal string) {
			if cookieVal == initialCookie {
				h.srv.ClearSessions()
			}
		}
		h.srv.onPasswordSubmit = func() {
			h.clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
		}
		h.srv.mu.Unlock()
		seedCookie(t, h, initialCookie)

		r1 := h.newRunner(t, nil)
		res1, err1 := r1.Run(t.Context())
		if err1 != nil {
			t.Fatalf("1st Run error = %v, want nil", err1)
		}
		if res1.TokyoDate != "2026-12-09" || res1.Outcome != OutcomeAcknowledged || !res1.Reauthenticated {
			t.Fatalf("1st Run result = %+v, want OutcomeAcknowledged on 2026-12-09 with Reauthenticated=true", res1)
		}

		rec, err := h.store.LoadRefreshRecord()
		if err != nil {
			t.Fatalf("LoadRefreshRecord: %v", err)
		}
		if rec == nil || rec.TokyoDate != "2026-12-09" || rec.Status != state.StatusAcknowledged {
			t.Fatalf("saved RefreshRecord = %+v, want acknowledged for 2026-12-09", rec)
		}
		if gotAttemptDate := clock.TokyoDate(rec.AttemptedAt); gotAttemptDate != rec.TokyoDate {
			t.Fatalf("clock.TokyoDate(rec.AttemptedAt) = %q, want %q", gotAttemptDate, rec.TokyoDate)
		}

		h.srv.mu.Lock()
		refreshesAfterR1 := h.srv.refreshCalls
		refreshPostsAfterR1 := len(h.srv.refreshPostPaths)
		h.srv.mu.Unlock()
		if refreshesAfterR1 != 1 || refreshPostsAfterR1 != 2 {
			t.Fatalf("after 1st Run: refreshes=%d refreshPosts=%d, want (1, 2)", refreshesAfterR1, refreshPostsAfterR1)
		}

		// Second invocation on 2026-12-09 skips with no additional refresh POSTs.
		h.clk.Advance(time.Minute)
		r2 := h.newRunner(t, nil)
		res2, err2 := r2.Run(t.Context())
		if err2 != nil {
			t.Fatalf("2nd Run error = %v, want nil", err2)
		}
		if res2.Outcome != OutcomeSkippedAlreadyAcknowledged || res2.TokyoDate != "2026-12-09" {
			t.Fatalf("2nd Run result = %+v, want OutcomeSkippedAlreadyAcknowledged on 2026-12-09", res2)
		}

		h.srv.mu.Lock()
		refreshesAfterR2 := h.srv.refreshCalls
		refreshPostsAfterR2 := len(h.srv.refreshPostPaths)
		h.srv.mu.Unlock()
		if refreshesAfterR2 != 1 || refreshPostsAfterR2 != 2 {
			t.Fatalf("after 2nd Run: refreshes=%d refreshPosts=%d, want (1, 2)", refreshesAfterR2, refreshPostsAfterR2)
		}
	})

	t.Run("CrossesMidnightDuringRetryReauthWhenNewDateAlreadyAcknowledged", func(t *testing.T) {
		t.Parallel()

		start := time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC)
		h := newAcceptanceHarness(t, start)
		ackAt := time.Date(2026, 12, 8, 15, 0, 1, 0, time.UTC)
		if err := h.store.SaveRefreshRecord(state.RefreshRecord{
			TokyoDate:      "2026-12-09",
			Status:         state.StatusAcknowledged,
			AttemptedAt:    ackAt.Add(-time.Second),
			AcknowledgedAt: &ackAt,
			AckSummary:     "pre-acknowledged-next-day",
		}); err != nil {
			t.Fatalf("seed refresh record: %v", err)
		}

		const initialCookie = "saved-cookie-midnight-retry-skip"
		h.srv.SetValidSession(initialCookie)
		h.srv.mu.Lock()
		h.srv.onVerifySuccess = func(cookieVal string) {
			if cookieVal == initialCookie {
				h.srv.ClearSessions()
			}
		}
		h.srv.onPasswordSubmit = func() {
			h.clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
		}
		h.srv.mu.Unlock()
		seedCookie(t, h, initialCookie)

		r := h.newRunner(t, nil)
		res, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("Run error = %v, want nil", err)
		}
		if res.TokyoDate != "2026-12-09" || res.Outcome != OutcomeSkippedAlreadyAcknowledged || !res.Reauthenticated {
			t.Fatalf("Run result = %+v, want OutcomeSkippedAlreadyAcknowledged on 2026-12-09 with Reauthenticated=true", res)
		}

		h.srv.mu.Lock()
		refreshes := h.srv.refreshCalls
		refreshPosts := len(h.srv.refreshPostPaths)
		h.srv.mu.Unlock()
		if refreshes != 0 || refreshPosts != 1 {
			t.Fatalf("refreshes=%d refreshPosts=%d, want (0, 1) — 0 retry POSTs after crossing midnight into acknowledged date", refreshes, refreshPosts)
		}
	})
}

func TestAcceptance_StateReuseAcrossEndpointsRejected(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	hA := newAcceptanceHarness(t, start)
	hA.basePath = "/app-a"
	hA.srv.mu.Lock()
	hA.srv.basePath = "/app-a"
	hA.srv.mu.Unlock()

	rA := hA.newRunner(t, nil)
	resA, errA := rA.Run(t.Context())
	if errA != nil {
		t.Fatalf("endpoint A Run error: %v", errA)
	}
	if resA.Outcome != OutcomeAcknowledged {
		t.Fatalf("endpoint A Outcome = %q, want %q", resA.Outcome, OutcomeAcknowledged)
	}

	origRec, err := hA.store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord after endpoint A: %v", err)
	}
	if origRec == nil || origRec.Target == nil {
		t.Fatalf("expected persisted Target after endpoint A, got %+v", origRec)
	}

	// Second harness sharing the exact same state directory, but pointing at /app-b on another server.
	hB := newAcceptanceHarness(t, start)
	hB.dir = hA.dir
	hB.store = hA.store
	hB.basePath = "/app-b"
	hB.srv.mu.Lock()
	hB.srv.basePath = "/app-b"
	hB.srv.mu.Unlock()

	rB := hB.newRunner(t, hA.store)
	resB, errB := rB.Run(t.Context())
	if !errors.Is(errB, ErrEndpointMismatch) {
		t.Fatalf("endpoint B Run error = %v, want ErrEndpointMismatch", errB)
	}
	if resB.Outcome != OutcomeFailed {
		t.Fatalf("endpoint B Outcome = %q, want %q", resB.Outcome, OutcomeFailed)
	}

	hB.srv.mu.Lock()
	bRequests := hB.srv.totalRequests
	hB.srv.mu.Unlock()
	if bRequests != 0 {
		t.Fatalf("endpoint B totalRequests = %d, want 0", bRequests)
	}

	afterRec, err := hA.store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord after endpoint B mismatch: %v", err)
	}
	if afterRec == nil || afterRec.Target == nil || *afterRec.Target != *origRec.Target || afterRec.Status != origRec.Status {
		t.Fatalf("refresh-state.json changed after mismatch: got %+v, want %+v", afterRec, origRec)
	}
	if _, statErr := os.Stat(filepath.Join(hA.dir, "alert-state.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("alert-state.json should not be created on endpoint mismatch, stat err = %v", statErr)
	}
}
