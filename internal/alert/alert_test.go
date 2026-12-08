package alert_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"mf-pull/internal/alert"
)

type memStore struct {
	state   alert.State
	loadErr error
	saveErr error
	saves   int
}

func (m *memStore) LoadAlertState() (alert.State, error) {
	if m.loadErr != nil {
		return alert.State{}, m.loadErr
	}
	return m.state, nil
}

func (m *memStore) SaveAlertState(st alert.State) error {
	if m.saveErr != nil {
		return m.saveErr
	}
	m.state = st
	m.saves++
	return nil
}

type spyNotifier struct {
	alerts []alert.Alert
	err    error
}

func (s *spyNotifier) Notify(_ context.Context, a alert.Alert) error {
	s.alerts = append(s.alerts, a)
	return s.err
}

type replacerScrubber struct {
	old string
	new string
}

func (r replacerScrubber) Scrub(s string) string {
	return strings.ReplaceAll(s, r.old, r.new)
}

func TestDedupNotifier_FirstRepeatedDifferentAndReset(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cur := t0
	clock := func() time.Time { return cur }

	store := &memStore{}
	inner := &spyNotifier{}
	d := alert.NewDedupNotifier(inner, store, nil, clock)

	first := alert.Alert{
		Key:      "refresh-failed",
		Severity: "error",
		Title:    "Refresh failed",
		Message:  "Upstream returned 503",
		Action:   "Check service status",
	}

	// First failure sends alert.
	sent, err := d.Send(t.Context(), first)
	if err != nil {
		t.Fatalf("first Send unexpected error: %v", err)
	}
	if !sent {
		t.Fatal("first Send got sent=false, want true")
	}
	if len(inner.alerts) != 1 {
		t.Fatalf("inner notify count = %d, want 1", len(inner.alerts))
	}
	if !inner.alerts[0].OccurredAt.Equal(t0) {
		t.Fatalf("OccurredAt = %v, want %v", inner.alerts[0].OccurredAt, t0)
	}
	if !store.state.Active || store.state.Key != "refresh-failed" || store.state.SuppressedCount != 0 {
		t.Fatalf("unexpected state after first alert: %+v", store.state)
	}

	// Repeated failure with same Key suppresses and increments SuppressedCount.
	t1 := t0.Add(5 * time.Minute)
	cur = t1
	sent, err = d.Send(t.Context(), first)
	if err != nil {
		t.Fatalf("second Send unexpected error: %v", err)
	}
	if sent {
		t.Fatal("second Send got sent=true, want false")
	}
	if len(inner.alerts) != 1 {
		t.Fatalf("inner notify count = %d, want 1", len(inner.alerts))
	}
	if store.state.SuppressedCount != 1 {
		t.Fatalf("SuppressedCount = %d, want 1", store.state.SuppressedCount)
	}
	if !store.state.FirstAlertAt.Equal(t0) || !store.state.LastAlertAt.Equal(t1) {
		t.Fatalf("timestamps mismatch: first=%v last=%v", store.state.FirstAlertAt, store.state.LastAlertAt)
	}

	// Third failure with same Key increments SuppressedCount again.
	t2 := t0.Add(10 * time.Minute)
	cur = t2
	sent, err = d.Send(t.Context(), first)
	if err != nil {
		t.Fatalf("third Send unexpected error: %v", err)
	}
	if sent {
		t.Fatal("third Send got sent=true, want false")
	}
	if store.state.SuppressedCount != 2 {
		t.Fatalf("SuppressedCount = %d, want 2", store.state.SuppressedCount)
	}

	// Different Key sends new alert and resets SuppressedCount.
	t3 := t0.Add(15 * time.Minute)
	cur = t3
	second := alert.Alert{
		Key:      "auth-expired",
		Severity: "critical",
		Title:    "Auth expired",
		Message:  "Re-login required",
		Action:   "Run login command",
	}
	sent, err = d.Send(t.Context(), second)
	if err != nil {
		t.Fatalf("different key Send unexpected error: %v", err)
	}
	if !sent {
		t.Fatal("different key Send got sent=false, want true")
	}
	if len(inner.alerts) != 2 {
		t.Fatalf("inner notify count = %d, want 2", len(inner.alerts))
	}
	if store.state.Key != "auth-expired" || store.state.SuppressedCount != 0 || !store.state.FirstAlertAt.Equal(t3) {
		t.Fatalf("unexpected state after key change: %+v", store.state)
	}

	// Reset clears active state so the original Key alerts again.
	if err = d.Reset(t.Context()); err != nil {
		t.Fatalf("Reset unexpected error: %v", err)
	}
	if store.state.Active {
		t.Fatalf("expected inactive state after Reset, got %+v", store.state)
	}

	t4 := t0.Add(20 * time.Minute)
	cur = t4
	sent, err = d.Send(t.Context(), first)
	if err != nil {
		t.Fatalf("post-reset Send unexpected error: %v", err)
	}
	if !sent {
		t.Fatal("post-reset Send got sent=false, want true")
	}
	if len(inner.alerts) != 3 {
		t.Fatalf("inner notify count = %d, want 3", len(inner.alerts))
	}
}

func TestDedupNotifier_FailedInnerDoesNotActivateState(t *testing.T) {
	t.Parallel()

	deliveryErr := errors.New("webhook down")
	store := &memStore{}
	inner := &spyNotifier{err: deliveryErr}
	d := alert.NewDedupNotifier(inner, store, nil, func() time.Time {
		return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	})

	a := alert.Alert{Key: "k1", Title: "Fail"}
	sent, err := d.Send(t.Context(), a)
	if !errors.Is(err, deliveryErr) {
		t.Fatalf("Send err = %v, want %v", err, deliveryErr)
	}
	if sent {
		t.Fatal("Send got sent=true on inner failure, want false")
	}
	if store.state.Active {
		t.Fatalf("state should remain inactive after failed Notify, got %+v", store.state)
	}
	if store.saves != 0 {
		t.Fatalf("expected 0 saves on failed Notify, got %d", store.saves)
	}

	// Retry once inner recovers succeeds immediately.
	inner.err = nil
	sent, err = d.Send(t.Context(), a)
	if err != nil {
		t.Fatalf("retry Send unexpected error: %v", err)
	}
	if !sent {
		t.Fatal("retry Send got sent=false, want true")
	}
	if !store.state.Active {
		t.Fatal("expected state active after retry success")
	}
}

func TestDedupNotifier_UnreadableStateStillDeliversAlert(t *testing.T) {
	t.Parallel()

	fixed := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	t.Run("load error delivers alert, surfaces loadErr, and heals state", func(t *testing.T) {
		t.Parallel()

		loadErr := errors.New("corrupt alert state")
		store := &memStore{loadErr: loadErr}
		inner := &spyNotifier{}
		d := alert.NewDedupNotifier(inner, store, nil, func() time.Time { return fixed })

		a := alert.Alert{Key: "auth_failed", Title: "Auth failed"}
		sent, err := d.Send(t.Context(), a)
		if !sent {
			t.Fatal("Send got sent=false, want true")
		}
		if !errors.Is(err, loadErr) {
			t.Fatalf("Send err = %v, want errors.Is(err, loadErr)", err)
		}
		if len(inner.alerts) != 1 || inner.alerts[0].Key != "auth_failed" {
			t.Fatalf("inner alerts = %+v, want 1 alert with key auth_failed", inner.alerts)
		}
		if !store.state.Active || store.state.Key != "auth_failed" || store.saves != 1 {
			t.Fatalf("expected healed active state saved once, got state=%+v saves=%d", store.state, store.saves)
		}
	})

	t.Run("load and save errors both surface with sent=true", func(t *testing.T) {
		t.Parallel()

		loadErr := errors.New("corrupt alert state")
		saveErr := errors.New("disk full")
		store := &memStore{loadErr: loadErr, saveErr: saveErr}
		inner := &spyNotifier{}
		d := alert.NewDedupNotifier(inner, store, nil, func() time.Time { return fixed })

		sent, err := d.Send(t.Context(), alert.Alert{Key: "k1", Title: "Fail"})
		if !sent {
			t.Fatal("Send got sent=false, want true")
		}
		if !errors.Is(err, loadErr) || !errors.Is(err, saveErr) {
			t.Fatalf("Send err = %v, want both loadErr and saveErr", err)
		}
		if len(inner.alerts) != 1 {
			t.Fatalf("inner alerts = %d, want 1", len(inner.alerts))
		}
	})

	t.Run("load and notify errors both surface with sent=false", func(t *testing.T) {
		t.Parallel()

		loadErr := errors.New("corrupt alert state")
		notifyErr := errors.New("webhook unreachable")
		store := &memStore{loadErr: loadErr}
		inner := &spyNotifier{err: notifyErr}
		d := alert.NewDedupNotifier(inner, store, nil, func() time.Time { return fixed })

		sent, err := d.Send(t.Context(), alert.Alert{Key: "k1", Title: "Fail"})
		if sent {
			t.Fatal("Send got sent=true, want false")
		}
		if !errors.Is(err, loadErr) || !errors.Is(err, notifyErr) {
			t.Fatalf("Send err = %v, want both loadErr and notifyErr", err)
		}
		if store.saves != 0 {
			t.Fatalf("expected 0 saves on notify failure, got %d", store.saves)
		}
	})
}

func TestDedupNotifier_ScrubberAppliedBeforeDeliveryAndDedup(t *testing.T) {
	t.Parallel()

	const placeholder = "TOKEN_VAL"
	scrubber := replacerScrubber{old: placeholder, new: "[REDACTED]"}
	store := &memStore{}
	inner := &spyNotifier{}
	d := alert.NewDedupNotifier(inner, store, scrubber, func() time.Time {
		return time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	})

	a := alert.Alert{
		Key:      "err-" + placeholder,
		Severity: "error-" + placeholder,
		Title:    "Title with " + placeholder,
		Message:  "Body containing " + placeholder,
		Action:   "Rotate " + placeholder,
	}

	sent, err := d.Send(t.Context(), a)
	if err != nil {
		t.Fatalf("Send unexpected error: %v", err)
	}
	if !sent {
		t.Fatal("Send got sent=false, want true")
	}
	if len(inner.alerts) != 1 {
		t.Fatalf("inner notify count = %d, want 1", len(inner.alerts))
	}

	got := inner.alerts[0]
	for name, val := range map[string]string{
		"Key":      got.Key,
		"Severity": got.Severity,
		"Title":    got.Title,
		"Message":  got.Message,
		"Action":   got.Action,
	} {
		if strings.Contains(val, placeholder) {
			t.Errorf("%s still contains unscrubbed marker: %q", name, val)
		}
		if !strings.Contains(val, "[REDACTED]") {
			t.Errorf("%s missing redaction marker: %q", name, val)
		}
	}
	if strings.Contains(store.state.Key, placeholder) {
		t.Errorf("persisted state Key was not scrubbed: %q", store.state.Key)
	}
}

func TestDedupNotifier_ResetEdgeCasesAndNilDependencies(t *testing.T) {
	t.Parallel()

	// Reset on canceled context returns context error.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	d := alert.NewDedupNotifier(alert.NopNotifier{}, &memStore{state: alert.State{Active: true}}, nil, nil)
	if err := d.Reset(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Reset with canceled ctx err = %v, want context.Canceled", err)
	}

	// Reset with inactive state does not save.
	store := &memStore{state: alert.State{Active: false}}
	d2 := alert.NewDedupNotifier(alert.NopNotifier{}, store, nil, nil)
	if err := d2.Reset(t.Context()); err != nil {
		t.Fatalf("Reset inactive unexpected error: %v", err)
	}
	if store.saves != 0 {
		t.Fatalf("expected 0 saves when resetting inactive state, got %d", store.saves)
	}

	// Nil store and nil inner do not panic.
	d3 := alert.NewDedupNotifier(nil, nil, nil, nil)
	if err := d3.Reset(t.Context()); err != nil {
		t.Fatalf("Reset nil store unexpected error: %v", err)
	}
	fixed := time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC)
	sent, err := d3.Send(t.Context(), alert.Alert{Key: "k", OccurredAt: fixed})
	if err != nil {
		t.Fatalf("Send nil deps unexpected error: %v", err)
	}
	if !sent {
		t.Fatal("Send nil deps got sent=false, want true")
	}
}

func TestWebhookNotifier(t *testing.T) {
	t.Parallel()

	var (
		gotMethod      string
		gotContentType string
		gotBody        []byte
		respStatus     = http.StatusNoContent
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("read request body: %v", readErr)
		}
		gotBody = body
		w.WriteHeader(respStatus)
		_, _ = w.Write([]byte("response body"))
	}))
	defer srv.Close()

	wn := alert.NewWebhookNotifier(srv.URL, srv.Client())
	occurred := time.Date(2026, 12, 8, 14, 30, 0, 0, time.UTC)
	want := alert.Alert{
		Key:        "session-expired",
		Severity:   "critical",
		Title:      "Session expired",
		Message:    "Re-authentication required",
		Action:     "Run mf-pull auth",
		OccurredAt: occurred,
	}

	if err := wn.Notify(t.Context(), want); err != nil {
		t.Fatalf("WebhookNotifier.Notify 2xx unexpected error: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotContentType)
	}

	var decoded alert.Alert
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("unmarshal webhook payload: %v", err)
	}
	if decoded.Key != want.Key ||
		decoded.Severity != want.Severity ||
		decoded.Title != want.Title ||
		decoded.Message != want.Message ||
		decoded.Action != want.Action ||
		!decoded.OccurredAt.Equal(want.OccurredAt) {
		t.Fatalf("decoded payload = %+v, want %+v", decoded, want)
	}

	// Non-2xx returns error wrapping ErrWebhookStatus.
	respStatus = http.StatusBadGateway
	err := wn.Notify(t.Context(), want)
	if !errors.Is(err, alert.ErrWebhookStatus) {
		t.Fatalf("WebhookNotifier.Notify 502 err = %v, want ErrWebhookStatus", err)
	}

	// Empty URL returns ErrEmptyWebhookURL.
	emptyWN := alert.NewWebhookNotifier("", nil)
	if emptyErr := emptyWN.Notify(t.Context(), want); !errors.Is(emptyErr, alert.ErrEmptyWebhookURL) {
		t.Fatalf("empty URL err = %v, want ErrEmptyWebhookURL", emptyErr)
	}
}

func TestLogNotifier(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ln := alert.NewLogNotifier(logger)

	occurred := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	a := alert.Alert{
		Key:        "sync-timeout",
		Severity:   "error",
		Title:      "Sync timed out",
		Message:    "Timed out after 30s",
		Action:     "Retry later",
		OccurredAt: occurred,
	}

	if err := ln.Notify(t.Context(), a); err != nil {
		t.Fatalf("LogNotifier.Notify unexpected error: %v", err)
	}

	var entry map[string]any
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log output: %v (raw: %s)", err, buf.String())
	}

	if entry["level"] != "ERROR" {
		t.Errorf("log level = %v, want ERROR", entry["level"])
	}
	checks := map[string]string{
		"key":      "sync-timeout",
		"severity": "error",
		"title":    "Sync timed out",
		"message":  "Timed out after 30s",
		"action":   "Retry later",
	}
	for field, wantVal := range checks {
		if entry[field] != wantVal {
			t.Errorf("log field %q = %v, want %q", field, entry[field], wantVal)
		}
	}

	// Default logger when nil is passed does not panic.
	nilLoggerNotifier := alert.NewLogNotifier(nil)
	if err := nilLoggerNotifier.Notify(t.Context(), a); err != nil {
		t.Fatalf("NewLogNotifier(nil).Notify unexpected error: %v", err)
	}
}

type errRoundTripper struct {
	err error
}

func (e errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}

func TestWebhookNotifier_RedactsCredentialBearingURLs(t *testing.T) {
	t.Parallel()

	t.Run("request construction failure redacts token", func(t *testing.T) {
		t.Parallel()

		rawURL := "https://hooks.example.com/services/DUMMY-BUILD-TOKEN-123\n"
		wn := alert.NewWebhookNotifier(rawURL, nil)
		err := wn.Notify(t.Context(), alert.Alert{Key: "k1", Title: "Fail"})
		if err == nil {
			t.Fatal("expected error for malformed webhook URL")
		}
		if !strings.Contains(err.Error(), "invalid control character") {
			t.Fatalf("error %q missing expected diagnostic 'invalid control character'", err.Error())
		}
		if strings.Contains(err.Error(), "DUMMY-BUILD-TOKEN-123") {
			t.Fatalf("error leaked webhook token: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "[redacted-webhook-url]") {
			t.Fatalf("error %q expected redacted placeholder", err.Error())
		}
	})

	t.Run("delivery failure to closed local port redacts path and query tokens", func(t *testing.T) {
		t.Parallel()

		var lc net.ListenConfig
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()

		rawURL := "https://user:DUMMY-USERPASS@127.0.0.1:" + strings.Split(addr, ":")[1] + "/hooks/DUMMY-DELIV-TOKEN-456?token=DUMMY-QUERY-789"
		wn := alert.NewWebhookNotifier(rawURL, &http.Client{Timeout: 2 * time.Second})
		notifyErr := wn.Notify(t.Context(), alert.Alert{Key: "k2", Title: "Fail"})
		if notifyErr == nil {
			t.Fatal("expected error for closed webhook port")
		}
		var opErr *net.OpError
		if !errors.As(notifyErr, &opErr) {
			t.Fatalf("expected wrapped *net.OpError, got %T: %v", notifyErr, notifyErr)
		}
		if !strings.Contains(strings.ToLower(notifyErr.Error()), "connection refused") {
			t.Fatalf("error %q missing connection refused diagnostic", notifyErr.Error())
		}
		for _, secret := range []string{"DUMMY-USERPASS", "DUMMY-DELIV-TOKEN-456", "DUMMY-QUERY-789"} {
			if strings.Contains(notifyErr.Error(), secret) {
				t.Fatalf("error leaked secret %q: %q", secret, notifyErr.Error())
			}
		}
		if !strings.Contains(notifyErr.Error(), "https://"+addr) {
			t.Fatalf("error %q should include sanitized scheme+host %q", notifyErr.Error(), "https://"+addr)
		}
	})

	t.Run("preserves wrapped error chain and scrubs url occurrences from inner error", func(t *testing.T) {
		t.Parallel()

		rawURL := "https://hooks.example.com/services/DUMMY-WRAP-TOKEN-999?key=DUMMY-WRAP-KEY"
		client := &http.Client{
			Transport: errRoundTripper{
				err: fmt.Errorf("upstream timeout calling %s: %w", rawURL, context.DeadlineExceeded),
			},
		}
		wn := alert.NewWebhookNotifier(rawURL, client)
		err := wn.Notify(t.Context(), alert.Alert{Key: "k3", Title: "Timeout"})
		if err == nil {
			t.Fatal("expected error")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected error to wrap context.DeadlineExceeded, got %v", err)
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			t.Fatalf("sanitized error must not expose *url.Error directly: %v", urlErr)
		}
		for _, secret := range []string{"DUMMY-WRAP-TOKEN-999", "DUMMY-WRAP-KEY"} {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaked secret %q: %q", secret, err.Error())
			}
		}
		if !strings.Contains(err.Error(), "https://hooks.example.com") {
			t.Fatalf("error %q should contain sanitized host", err.Error())
		}
	})
}
