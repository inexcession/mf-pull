package runner_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mf-pull/internal/alert"
	"mf-pull/internal/clock"
	"mf-pull/internal/mfclient"
	"mf-pull/internal/runner"
	"mf-pull/internal/secrets"
	"mf-pull/internal/state"
)

type mockRefreshResult struct {
	ack mfclient.RefreshAck
	err error
}

type mockMFClient struct {
	calls []string

	checkSessionCalls int
	signInCalls       int
	refreshCalls      int

	checkSessionErrs []error
	signInErrs       []error
	refreshResults   []mockRefreshResult
	cookies          []state.StoredCookie
	onSignIn         func()
	onRefresh        func()
}

func (m *mockMFClient) CheckSession(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.calls = append(m.calls, "CheckSession")
	idx := m.checkSessionCalls
	m.checkSessionCalls++
	if idx < len(m.checkSessionErrs) {
		return m.checkSessionErrs[idx]
	}
	return nil
}

func (m *mockMFClient) SignIn(ctx context.Context, creds secrets.Store) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if creds == nil {
		return errors.New("nil creds store")
	}
	m.calls = append(m.calls, "SignIn")
	if m.onSignIn != nil {
		m.onSignIn()
	}
	idx := m.signInCalls
	m.signInCalls++
	if idx < len(m.signInErrs) {
		return m.signInErrs[idx]
	}
	return nil
}

func (m *mockMFClient) RequestBulkRefresh(ctx context.Context) (mfclient.RefreshAck, error) {
	if err := ctx.Err(); err != nil {
		return mfclient.RefreshAck{}, err
	}
	m.calls = append(m.calls, "RequestBulkRefresh")
	if m.onRefresh != nil {
		m.onRefresh()
	}
	idx := m.refreshCalls
	m.refreshCalls++
	if idx < len(m.refreshResults) {
		return m.refreshResults[idx].ack, m.refreshResults[idx].err
	}
	return mfclient.RefreshAck{Status: "ok", AccountsUpdating: true}, nil
}

func (m *mockMFClient) ExportCookies() []state.StoredCookie {
	out := make([]state.StoredCookie, len(m.cookies))
	copy(out, m.cookies)
	return out
}

type mockCredsStore struct{}

func (mockCredsStore) Email(context.Context) (string, error)    { return "user@example.test", nil }
func (mockCredsStore) Password(context.Context) (string, error) { return "test-password", nil }
func (mockCredsStore) TOTPSeed(context.Context) (string, error) { return "JBSWY3DPEHPK3PXP", nil }

type spyNotifier struct {
	alerts []alert.Alert
	err    error
}

func (s *spyNotifier) Notify(_ context.Context, a alert.Alert) error {
	s.alerts = append(s.alerts, a)
	return s.err
}

func newTestRunner(
	t *testing.T,
	dir string,
	client runner.MFClient,
	clk clock.Clock,
	notifier *alert.DedupNotifier,
	hasSavedSession bool,
) (*runner.Runner, *state.Store) {
	t.Helper()
	store := state.NewStore(dir)
	if notifier == nil {
		notifier = alert.NewDedupNotifier(
			alert.NopNotifier{},
			&runner.AlertStateAdapter{Store: store},
			nil,
			clk.Now,
		)
	}
	r, err := runner.New(runner.Config{
		Store:           store,
		Client:          client,
		Creds:           mockCredsStore{},
		Clock:           clk,
		Notifier:        notifier,
		HasSavedSession: hasSavedSession,
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}
	return r, store
}

func TestNewValidationAndDefaults(t *testing.T) {
	t.Parallel()

	store := state.NewStore(t.TempDir())
	client := &mockMFClient{}
	creds := mockCredsStore{}

	if _, err := runner.New(runner.Config{Client: client, Creds: creds}); err == nil {
		t.Fatal("expected error when Store is nil")
	}
	if _, err := runner.New(runner.Config{Store: store, Creds: creds}); err == nil {
		t.Fatal("expected error when Client is nil")
	}
	if _, err := runner.New(runner.Config{Store: store, Client: client}); err == nil {
		t.Fatal("expected error when Creds is nil")
	}

	r, err := runner.New(runner.Config{
		Store:  store,
		Client: client,
		Creds:  creds,
	})
	if err != nil {
		t.Fatalf("runner.New with defaults failed: %v", err)
	}
	if r == nil {
		t.Fatal("runner.New returned nil")
	}
}

func TestAlertStateAdapterNilStoreAndRoundtrip(t *testing.T) {
	t.Parallel()

	var nilAdapter *runner.AlertStateAdapter
	if _, err := nilAdapter.LoadAlertState(); err == nil {
		t.Fatal("expected error on nil AlertStateAdapter.LoadAlertState")
	}
	if err := nilAdapter.SaveAlertState(alert.State{}); err == nil {
		t.Fatal("expected error on nil AlertStateAdapter.SaveAlertState")
	}

	emptyAdapter := &runner.AlertStateAdapter{}
	if _, err := emptyAdapter.LoadAlertState(); err == nil {
		t.Fatal("expected error on nil Store in LoadAlertState")
	}
	if err := emptyAdapter.SaveAlertState(alert.State{}); err == nil {
		t.Fatal("expected error on nil Store in SaveAlertState")
	}

	store := state.NewStore(t.TempDir())
	adapter := &runner.AlertStateAdapter{Store: store}
	want := alert.State{
		Active:          true,
		Key:             "auth_failed",
		FirstAlertAt:    time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
		LastAlertAt:     time.Date(2026, 12, 8, 13, 0, 0, 0, time.UTC),
		SuppressedCount: 2,
	}
	if err := adapter.SaveAlertState(want); err != nil {
		t.Fatalf("SaveAlertState: %v", err)
	}
	got, err := adapter.LoadAlertState()
	if err != nil {
		t.Fatalf("LoadAlertState: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadAlertState = %+v, want %+v", got, want)
	}
}

func TestRunHappyPathWithSavedSession(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	// 2026-12-08 15:30 UTC == 2026-12-09 00:30 JST (tests Tokyo date calculation).
	clk := clock.NewFixed(time.Date(2026, 12, 8, 15, 30, 0, 0, time.UTC))
	store := state.NewStore(dir)

	// Pre-populate an active alert state to verify recovery resets it.
	if err := store.SaveAlertState(state.AlertState{
		Active:          true,
		Key:             "auth_failed",
		FirstAlertAt:    clk.Now().Add(-time.Hour),
		LastAlertAt:     clk.Now().Add(-time.Minute),
		SuppressedCount: 3,
	}); err != nil {
		t.Fatalf("seed alert state: %v", err)
	}

	rotatedCookies := []state.StoredCookie{
		{
			Name:     "_mf_session",
			Value:    "rotated-cookie-val",
			Domain:   "moneyforward.com",
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		},
	}

	var seenInFlight bool
	client := &mockMFClient{
		cookies: rotatedCookies,
		refreshResults: []mockRefreshResult{
			{ack: mfclient.RefreshAck{Status: "accepted", AccountsUpdating: true}},
		},
	}
	client.onRefresh = func() {
		rec, err := store.LoadRefreshRecord()
		if err != nil {
			t.Errorf("LoadRefreshRecord during refresh: %v", err)
			return
		}
		if rec != nil && rec.Status == state.StatusInFlight && rec.TokyoDate == "2026-12-09" {
			seenInFlight = true
		}
	}

	spy := &spyNotifier{}
	notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: store}, nil, clk.Now)
	r, _ := newTestRunner(t, dir, client, clk, notifier, true)

	res, err := r.Run(t.Context())
	if err != nil {
		t.Fatalf("Run unexpected error: %v", err)
	}
	if res.TokyoDate != "2026-12-09" {
		t.Fatalf("TokyoDate = %q, want %q", res.TokyoDate, "2026-12-09")
	}
	if res.Outcome != runner.OutcomeAcknowledged {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, runner.OutcomeAcknowledged)
	}
	if res.Reauthenticated {
		t.Fatal("Reauthenticated = true, want false")
	}
	if res.AckSummary != "accepted" {
		t.Fatalf("AckSummary = %q, want %q", res.AckSummary, "accepted")
	}
	if !seenInFlight {
		t.Fatal("in_flight record was not persisted before RequestBulkRefresh")
	}
	if !reflect.DeepEqual(client.calls, []string{"CheckSession", "RequestBulkRefresh"}) {
		t.Fatalf("client calls = %v, want [CheckSession RequestBulkRefresh]", client.calls)
	}
	if client.signInCalls != 0 {
		t.Fatalf("SignIn called %d times, want 0", client.signInCalls)
	}

	rec, err := store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord: %v", err)
	}
	if rec == nil || rec.Status != state.StatusAcknowledged || rec.TokyoDate != "2026-12-09" || rec.AckSummary != "accepted" {
		t.Fatalf("unexpected saved refresh record: %+v", rec)
	}
	if rec.AcknowledgedAt == nil {
		t.Fatal("AcknowledgedAt should be populated")
	}

	savedCookies, err := store.Cookies().Load()
	if err != nil {
		t.Fatalf("Cookies().Load: %v", err)
	}
	if !reflect.DeepEqual(savedCookies, rotatedCookies) {
		t.Fatalf("saved cookies = %+v, want %+v", savedCookies, rotatedCookies)
	}

	alertState, err := store.LoadAlertState()
	if err != nil {
		t.Fatalf("LoadAlertState: %v", err)
	}
	if alertState.Active {
		t.Fatalf("alertState.Active = true, want false after successful refresh")
	}
	if len(spy.alerts) != 0 {
		t.Fatalf("unexpected alerts sent: %+v", spy.alerts)
	}
}

func TestRunExpiredSessionTriggersSingleSignInAndSingleRefresh(t *testing.T) {
	t.Parallel()

	t.Run("expired_on_check_session", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		cookies := []state.StoredCookie{{Name: "session", Value: "fresh"}}
		client := &mockMFClient{
			checkSessionErrs: []error{mfclient.ErrSessionExpired},
			refreshResults: []mockRefreshResult{
				{ack: mfclient.RefreshAck{Status: "ok", AccountsUpdating: true}},
			},
			cookies: cookies,
		}

		r, store := newTestRunner(t, dir, client, clk, nil, true)
		res, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("Run unexpected error: %v", err)
		}
		if res.Outcome != runner.OutcomeAcknowledged {
			t.Fatalf("Outcome = %q, want %q", res.Outcome, runner.OutcomeAcknowledged)
		}
		if !res.Reauthenticated {
			t.Fatal("Reauthenticated = false, want true")
		}
		if !reflect.DeepEqual(client.calls, []string{"CheckSession", "SignIn", "RequestBulkRefresh"}) {
			t.Fatalf("client calls = %v, want [CheckSession SignIn RequestBulkRefresh]", client.calls)
		}
		savedCookies, err := store.Cookies().Load()
		if err != nil {
			t.Fatalf("Cookies().Load: %v", err)
		}
		if !reflect.DeepEqual(savedCookies, cookies) {
			t.Fatalf("saved cookies = %+v, want %+v", savedCookies, cookies)
		}
	})

	t.Run("expired_during_refresh_retries_once", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		cookies := []state.StoredCookie{{Name: "session", Value: "reauthed"}}
		client := &mockMFClient{
			refreshResults: []mockRefreshResult{
				{err: mfclient.ErrSessionExpired},
				{ack: mfclient.RefreshAck{Status: "queued", AccountsUpdating: true}},
			},
			cookies: cookies,
		}

		r, store := newTestRunner(t, dir, client, clk, nil, true)
		res, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("Run unexpected error: %v", err)
		}
		if res.Outcome != runner.OutcomeAcknowledged || !res.Reauthenticated || res.AckSummary != "queued" {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !reflect.DeepEqual(client.calls, []string{"CheckSession", "RequestBulkRefresh", "SignIn", "RequestBulkRefresh"}) {
			t.Fatalf("client calls = %v", client.calls)
		}
		savedCookies, err := store.Cookies().Load()
		if err != nil {
			t.Fatalf("Cookies().Load: %v", err)
		}
		if !reflect.DeepEqual(savedCookies, cookies) {
			t.Fatalf("saved cookies = %+v, want %+v", savedCookies, cookies)
		}
	})

	t.Run("expired_during_refresh_and_signin_fails_does_not_leave_inflight", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		store := state.NewStore(dir)
		spy := &spyNotifier{}
		notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: store}, nil, clk.Now)
		client := &mockMFClient{
			refreshResults: []mockRefreshResult{{err: mfclient.ErrSessionExpired}},
			signInErrs:     []error{mfclient.ErrInvalidCredentials},
		}

		r, _ := newTestRunner(t, dir, client, clk, notifier, true)
		res, err := r.Run(t.Context())
		if !errors.Is(err, mfclient.ErrInvalidCredentials) {
			t.Fatalf("Run error = %v, want ErrInvalidCredentials", err)
		}
		if res.Outcome != runner.OutcomeFailed {
			t.Fatalf("Outcome = %q, want %q", res.Outcome, runner.OutcomeFailed)
		}
		rec, loadErr := store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if rec != nil {
			t.Fatalf("expected no refresh record left behind after rejected unauthenticated refresh, got %+v", rec)
		}
		if len(spy.alerts) != 1 || spy.alerts[0].Key != "auth_invalid_credentials" {
			t.Fatalf("unexpected alerts: %+v", spy.alerts)
		}
	})

	t.Run("no_saved_session_signs_in_directly", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		client := &mockMFClient{}

		r, _ := newTestRunner(t, dir, client, clk, nil, false)
		res, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("Run unexpected error: %v", err)
		}
		if res.Outcome != runner.OutcomeAcknowledged || !res.Reauthenticated {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !reflect.DeepEqual(client.calls, []string{"SignIn", "RequestBulkRefresh"}) {
			t.Fatalf("client calls = %v, want [SignIn RequestBulkRefresh]", client.calls)
		}
	})
}

func TestRunAlreadyAcknowledgedTodaySkipsWithoutCallingClient(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	today := clock.TokyoDate(clk.Now())
	store := state.NewStore(dir)
	ackAt := clk.Now().Add(-10 * time.Minute)
	if err := store.SaveRefreshRecord(state.RefreshRecord{
		TokyoDate:      today,
		Status:         state.StatusAcknowledged,
		AttemptedAt:    ackAt.Add(-2 * time.Second),
		AcknowledgedAt: &ackAt,
		AckSummary:     "already-ok",
	}); err != nil {
		t.Fatalf("SaveRefreshRecord: %v", err)
	}

	client := &mockMFClient{}
	r, _ := newTestRunner(t, dir, client, clk, nil, true)

	res, err := r.Run(t.Context())
	if err != nil {
		t.Fatalf("Run unexpected error: %v", err)
	}
	if res.Outcome != runner.OutcomeSkippedAlreadyAcknowledged {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, runner.OutcomeSkippedAlreadyAcknowledged)
	}
	if res.AckSummary != "already-ok" {
		t.Fatalf("AckSummary = %q, want %q", res.AckSummary, "already-ok")
	}
	if len(client.calls) != 0 {
		t.Fatalf("expected zero client calls, got %v", client.calls)
	}
}

func TestRunCrashedInFlightPromotesToOutcomeUnknownAlertsOnceAndBlocks(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	today := clock.TokyoDate(clk.Now())
	store := state.NewStore(dir)
	if err := store.SaveRefreshRecord(state.RefreshRecord{
		TokyoDate:   today,
		Status:      state.StatusInFlight,
		AttemptedAt: clk.Now().Add(-5 * time.Minute),
	}); err != nil {
		t.Fatalf("SaveRefreshRecord: %v", err)
	}

	spy := &spyNotifier{}
	notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: store}, nil, clk.Now)
	client := &mockMFClient{}
	r, _ := newTestRunner(t, dir, client, clk, notifier, true)

	// First run promotes in_flight -> outcome_unknown and sends alert.
	res1, err1 := r.Run(t.Context())
	if !errors.Is(err1, runner.ErrOutcomeUnknown) {
		t.Fatalf("first Run error = %v, want ErrOutcomeUnknown", err1)
	}
	if res1.Outcome != runner.OutcomeBlockedUnknown {
		t.Fatalf("first Outcome = %q, want %q", res1.Outcome, runner.OutcomeBlockedUnknown)
	}
	if len(client.calls) != 0 {
		t.Fatalf("expected zero client calls, got %v", client.calls)
	}

	rec, err := store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord: %v", err)
	}
	if rec == nil || rec.Status != state.StatusOutcomeUnknown || rec.LastErrorCategory != "process_interrupted" {
		t.Fatalf("unexpected record after promotion: %+v", rec)
	}
	if len(spy.alerts) != 1 {
		t.Fatalf("alert count = %d, want 1", len(spy.alerts))
	}
	wantKey := "outcome_unknown:" + today
	if spy.alerts[0].Key != wantKey || spy.alerts[0].Severity != "error" {
		t.Fatalf("unexpected alert: %+v", spy.alerts[0])
	}
	if !strings.Contains(strings.ToLower(spy.alerts[0].Action), "money forward") {
		t.Fatalf("alert action should mention checking Money Forward manually: %q", spy.alerts[0].Action)
	}

	// Second run on the same Tokyo date remains blocked and deduplicates the alert.
	clk.Advance(10 * time.Minute)
	res2, err2 := r.Run(t.Context())
	if !errors.Is(err2, runner.ErrOutcomeUnknown) {
		t.Fatalf("second Run error = %v, want ErrOutcomeUnknown", err2)
	}
	if res2.Outcome != runner.OutcomeBlockedUnknown {
		t.Fatalf("second Outcome = %q, want %q", res2.Outcome, runner.OutcomeBlockedUnknown)
	}
	if len(spy.alerts) != 1 {
		t.Fatalf("expected duplicate alert to be suppressed, got %d alerts", len(spy.alerts))
	}
	if len(client.calls) != 0 {
		t.Fatalf("expected zero client calls on second run, got %v", client.calls)
	}

	// Advancing to the next Tokyo date allows a new run to proceed.
	clk.Advance(24 * time.Hour)
	res3, err3 := r.Run(t.Context())
	if err3 != nil {
		t.Fatalf("next-day Run unexpected error: %v", err3)
	}
	if res3.Outcome != runner.OutcomeAcknowledged {
		t.Fatalf("next-day Outcome = %q, want %q", res3.Outcome, runner.OutcomeAcknowledged)
	}
}

func TestRunTransportAndUnacknowledgedErrorsMarkOutcomeUnknown(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		refreshErr   error
		wantCategory string
	}{
		{
			name:         "transport_interrupted",
			refreshErr:   mfclient.ErrTransportInterrupted,
			wantCategory: "transport_interrupted",
		},
		{
			name:         "unacknowledged_refresh",
			refreshErr:   mfclient.ErrUnacknowledgedRefresh,
			wantCategory: "unacknowledged_refresh",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			today := clock.TokyoDate(clk.Now())
			store := state.NewStore(dir)
			spy := &spyNotifier{}
			notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: store}, nil, clk.Now)
			client := &mockMFClient{
				refreshResults: []mockRefreshResult{{err: tc.refreshErr}},
			}

			r, _ := newTestRunner(t, dir, client, clk, notifier, true)
			res, err := r.Run(t.Context())
			if !errors.Is(err, runner.ErrOutcomeUnknown) || !errors.Is(err, tc.refreshErr) {
				t.Fatalf("Run error = %v, want ErrOutcomeUnknown and %v", err, tc.refreshErr)
			}
			if res.Outcome != runner.OutcomeBlockedUnknown {
				t.Fatalf("Outcome = %q, want %q", res.Outcome, runner.OutcomeBlockedUnknown)
			}
			rec, loadErr := store.LoadRefreshRecord()
			if loadErr != nil {
				t.Fatalf("LoadRefreshRecord: %v", loadErr)
			}
			if rec == nil || rec.Status != state.StatusOutcomeUnknown || rec.LastErrorCategory != tc.wantCategory {
				t.Fatalf("unexpected record: %+v", rec)
			}
			if len(spy.alerts) != 1 || spy.alerts[0].Key != "outcome_unknown:"+today {
				t.Fatalf("unexpected alerts: %+v", spy.alerts)
			}
		})
	}
}

func TestRunLockHeldSkipsCleanly(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	lock, err := state.TryAcquireLock(dir)
	if err != nil {
		t.Fatalf("TryAcquireLock: %v", err)
	}
	defer func() {
		_ = lock.Release()
	}()

	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	client := &mockMFClient{}
	r, _ := newTestRunner(t, dir, client, clk, nil, true)

	res, runErr := r.Run(t.Context())
	if runErr != nil {
		t.Fatalf("Run unexpected error when locked: %v", runErr)
	}
	if res.Outcome != runner.OutcomeSkippedLocked {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, runner.OutcomeSkippedLocked)
	}
	if res.TokyoDate != "2026-12-08" {
		t.Fatalf("TokyoDate = %q, want %q", res.TokyoDate, "2026-12-08")
	}
	if len(client.calls) != 0 {
		t.Fatalf("expected zero client calls when locked, got %v", client.calls)
	}
}

func TestRunAuthFailuresDeduplicateAlertAndResetAfterRecovery(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	store := state.NewStore(dir)
	spy := &spyNotifier{}
	notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: store}, nil, clk.Now)

	client := &mockMFClient{
		checkSessionErrs: []error{
			mfclient.ErrSessionExpired,
			mfclient.ErrSessionExpired,
			mfclient.ErrSessionExpired,
			mfclient.ErrSessionExpired,
		},
		signInErrs: []error{
			mfclient.ErrInvalidCredentials,
			mfclient.ErrInvalidCredentials,
			nil,
			mfclient.ErrInvalidCredentials,
		},
	}

	r, _ := newTestRunner(t, dir, client, clk, notifier, true)

	// 1st failure sends alert.
	res1, err1 := r.Run(t.Context())
	if !errors.Is(err1, mfclient.ErrInvalidCredentials) {
		t.Fatalf("1st Run error = %v, want ErrInvalidCredentials", err1)
	}
	if res1.Outcome != runner.OutcomeFailed {
		t.Fatalf("1st Outcome = %q, want %q", res1.Outcome, runner.OutcomeFailed)
	}
	if client.refreshCalls != 0 {
		t.Fatalf("RequestBulkRefresh called %d times on auth failure, want 0", client.refreshCalls)
	}
	if len(spy.alerts) != 1 || spy.alerts[0].Key != "auth_invalid_credentials" {
		t.Fatalf("unexpected alerts after 1st failure: %+v", spy.alerts)
	}

	// 2nd identical failure is suppressed.
	clk.Advance(5 * time.Minute)
	res2, err2 := r.Run(t.Context())
	if !errors.Is(err2, mfclient.ErrInvalidCredentials) {
		t.Fatalf("2nd Run error = %v, want ErrInvalidCredentials", err2)
	}
	if res2.Outcome != runner.OutcomeFailed {
		t.Fatalf("2nd Outcome = %q, want %q", res2.Outcome, runner.OutcomeFailed)
	}
	if client.refreshCalls != 0 {
		t.Fatalf("RequestBulkRefresh called %d times on auth failure, want 0", client.refreshCalls)
	}
	if len(spy.alerts) != 1 {
		t.Fatalf("expected repeat alert suppression, got %d alerts", len(spy.alerts))
	}

	alertSt, err := store.LoadAlertState()
	if err != nil {
		t.Fatalf("LoadAlertState: %v", err)
	}
	if !alertSt.Active || alertSt.SuppressedCount != 1 {
		t.Fatalf("unexpected alert state: %+v", alertSt)
	}

	// 3rd run recovers -> refreshes and resets alert dedup state.
	clk.Advance(5 * time.Minute)
	res3, err3 := r.Run(t.Context())
	if err3 != nil {
		t.Fatalf("3rd Run unexpected error: %v", err3)
	}
	if res3.Outcome != runner.OutcomeAcknowledged {
		t.Fatalf("3rd Outcome = %q, want %q", res3.Outcome, runner.OutcomeAcknowledged)
	}
	if client.refreshCalls != 1 {
		t.Fatalf("RequestBulkRefresh calls = %d, want 1", client.refreshCalls)
	}

	alertSt, err = store.LoadAlertState()
	if err != nil {
		t.Fatalf("LoadAlertState after recovery: %v", err)
	}
	if alertSt.Active {
		t.Fatalf("expected alert state reset after recovery, got %+v", alertSt)
	}

	// Next day, the same auth failure alerts again because recovery reset dedup state.
	clk.Advance(24 * time.Hour)
	res4, err4 := r.Run(t.Context())
	if !errors.Is(err4, mfclient.ErrInvalidCredentials) {
		t.Fatalf("4th Run error = %v, want ErrInvalidCredentials", err4)
	}
	if res4.Outcome != runner.OutcomeFailed {
		t.Fatalf("4th Outcome = %q, want %q", res4.Outcome, runner.OutcomeFailed)
	}
	if len(spy.alerts) != 2 || spy.alerts[1].Key != "auth_invalid_credentials" {
		t.Fatalf("unexpected alerts after recovery + new failure: %+v", spy.alerts)
	}
}

func TestRunAuthErrorClassifications(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		signErr error
		wantKey string
	}{
		{
			name:    "invalid_credentials",
			signErr: mfclient.ErrInvalidCredentials,
			wantKey: "auth_invalid_credentials",
		},
		{
			name:    "invalid_totp",
			signErr: mfclient.ErrInvalidTOTP,
			wantKey: "auth_invalid_totp",
		},
		{
			name:    "interactive_challenge",
			signErr: mfclient.ErrInteractiveChallenge,
			wantKey: "auth_interactive_challenge",
		},
		{
			name:    "generic_auth_failure",
			signErr: errors.New("unexpected upstream 500"),
			wantKey: "auth_failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			store := state.NewStore(dir)
			spy := &spyNotifier{}
			notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: store}, nil, clk.Now)
			client := &mockMFClient{signInErrs: []error{tc.signErr}}

			r, _ := newTestRunner(t, dir, client, clk, notifier, false)
			res, err := r.Run(t.Context())
			if !errors.Is(err, tc.signErr) {
				t.Fatalf("Run error = %v, want %v", err, tc.signErr)
			}
			if res.Outcome != runner.OutcomeFailed {
				t.Fatalf("Outcome = %q, want %q", res.Outcome, runner.OutcomeFailed)
			}
			if client.refreshCalls != 0 {
				t.Fatalf("RequestBulkRefresh called %d times, want 0", client.refreshCalls)
			}
			if len(spy.alerts) != 1 || spy.alerts[0].Key != tc.wantKey {
				t.Fatalf("alerts = %+v, want single alert with key %q", spy.alerts, tc.wantKey)
			}
		})
	}
}

func TestCheckLoginSignsInSavesCookiesNeverRefreshesAndHandlesLockAndAlerts(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	store := state.NewStore(dir)
	spy := &spyNotifier{}
	notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: store}, nil, clk.Now)

	cookies := []state.StoredCookie{
		{Name: "_mf_session", Value: "checked-login-cookie", Domain: "moneyforward.com", Path: "/"},
	}
	client := &mockMFClient{
		signInErrs: []error{mfclient.ErrInteractiveChallenge, nil},
		cookies:    cookies,
	}

	r, _ := newTestRunner(t, dir, client, clk, notifier, false)

	// Failure sends deduplicated alert and never refreshes.
	err := r.CheckLogin(t.Context())
	if !errors.Is(err, mfclient.ErrInteractiveChallenge) {
		t.Fatalf("CheckLogin error = %v, want ErrInteractiveChallenge", err)
	}
	if client.refreshCalls != 0 {
		t.Fatalf("RequestBulkRefresh called %d times, want 0", client.refreshCalls)
	}
	if len(spy.alerts) != 1 || spy.alerts[0].Key != "auth_interactive_challenge" {
		t.Fatalf("unexpected alerts: %+v", spy.alerts)
	}

	// Success signs in, saves cookies, resets alert state, and never touches refresh-state.json.
	if err = r.CheckLogin(t.Context()); err != nil {
		t.Fatalf("CheckLogin recovery error: %v", err)
	}
	if client.refreshCalls != 0 {
		t.Fatalf("RequestBulkRefresh called %d times, want 0", client.refreshCalls)
	}
	if !reflect.DeepEqual(client.calls, []string{"SignIn", "SignIn"}) {
		t.Fatalf("client calls = %v, want [SignIn SignIn]", client.calls)
	}
	savedCookies, err := store.Cookies().Load()
	if err != nil {
		t.Fatalf("Cookies().Load: %v", err)
	}
	if !reflect.DeepEqual(savedCookies, cookies) {
		t.Fatalf("saved cookies = %+v, want %+v", savedCookies, cookies)
	}
	alertSt, err := store.LoadAlertState()
	if err != nil {
		t.Fatalf("LoadAlertState: %v", err)
	}
	if alertSt.Active {
		t.Fatalf("expected alert state reset after CheckLogin success, got %+v", alertSt)
	}
	if rec, loadErr := store.LoadRefreshRecord(); loadErr != nil || rec != nil {
		t.Fatalf("CheckLogin must not create refresh-state.json, got rec=%+v err=%v", rec, loadErr)
	}

	// Locked state directory returns state.ErrLocked without calling SignIn.
	lock, err := state.TryAcquireLock(filepath.Clean(dir))
	if err != nil {
		t.Fatalf("TryAcquireLock: %v", err)
	}
	defer func() {
		_ = lock.Release()
	}()

	err = r.CheckLogin(t.Context())
	if !errors.Is(err, state.ErrLocked) {
		t.Fatalf("CheckLogin when locked error = %v, want state.ErrLocked", err)
	}
	if client.signInCalls != 2 {
		t.Fatalf("SignIn calls = %d, want 2 (no call when locked)", client.signInCalls)
	}
}

func TestRunCrossesTokyoMidnightDuringAuthAndRetry(t *testing.T) {
	t.Parallel()

	t.Run("crosses_midnight_during_initial_signin", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		// 2026-12-08 14:59:55 UTC == 2026-12-08 23:59:55 JST.
		clk := clock.NewFixed(time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC))
		store := state.NewStore(dir)

		var seenInFlightDates []string
		client := &mockMFClient{
			onSignIn: func() {
				clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
			},
			onRefresh: func() {
				rec, err := store.LoadRefreshRecord()
				if err != nil {
					t.Errorf("LoadRefreshRecord during refresh: %v", err)
					return
				}
				if rec != nil {
					seenInFlightDates = append(seenInFlightDates, rec.TokyoDate)
				}
			},
		}

		r, _ := newTestRunner(t, dir, client, clk, nil, false)
		res1, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("first Run unexpected error: %v", err)
		}
		if res1.TokyoDate != "2026-12-09" {
			t.Fatalf("res1.TokyoDate = %q, want %q", res1.TokyoDate, "2026-12-09")
		}
		if res1.Outcome != runner.OutcomeAcknowledged {
			t.Fatalf("res1.Outcome = %q, want %q", res1.Outcome, runner.OutcomeAcknowledged)
		}
		if !reflect.DeepEqual(seenInFlightDates, []string{"2026-12-09"}) {
			t.Fatalf("seenInFlightDates = %v, want [2026-12-09]", seenInFlightDates)
		}

		rec, err := store.LoadRefreshRecord()
		if err != nil {
			t.Fatalf("LoadRefreshRecord: %v", err)
		}
		if rec == nil || rec.TokyoDate != "2026-12-09" || rec.Status != state.StatusAcknowledged {
			t.Fatalf("unexpected saved record: %+v", rec)
		}
		if gotAttemptDate := clock.TokyoDate(rec.AttemptedAt); gotAttemptDate != rec.TokyoDate {
			t.Fatalf("clock.TokyoDate(rec.AttemptedAt) = %q, want %q", gotAttemptDate, rec.TokyoDate)
		}

		// Second invocation on the new Tokyo date skips without calling RequestBulkRefresh again.
		res2, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("second Run unexpected error: %v", err)
		}
		if res2.Outcome != runner.OutcomeSkippedAlreadyAcknowledged {
			t.Fatalf("res2.Outcome = %q, want %q", res2.Outcome, runner.OutcomeSkippedAlreadyAcknowledged)
		}
		if res2.TokyoDate != "2026-12-09" {
			t.Fatalf("res2.TokyoDate = %q, want %q", res2.TokyoDate, "2026-12-09")
		}
		if client.refreshCalls != 1 {
			t.Fatalf("client.refreshCalls = %d, want 1", client.refreshCalls)
		}
	})

	t.Run("crosses_midnight_during_retry_reauth", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC))
		store := state.NewStore(dir)

		var seenInFlightDates []string
		client := &mockMFClient{
			refreshResults: []mockRefreshResult{
				{err: mfclient.ErrSessionExpired},
				{ack: mfclient.RefreshAck{Status: "accepted", AccountsUpdating: true}},
			},
			onSignIn: func() {
				clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
			},
			onRefresh: func() {
				rec, err := store.LoadRefreshRecord()
				if err != nil {
					t.Errorf("LoadRefreshRecord during refresh: %v", err)
					return
				}
				if rec != nil {
					seenInFlightDates = append(seenInFlightDates, rec.TokyoDate)
				}
			},
		}

		r, _ := newTestRunner(t, dir, client, clk, nil, true)
		res1, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("first Run unexpected error: %v", err)
		}
		if res1.TokyoDate != "2026-12-09" || res1.Outcome != runner.OutcomeAcknowledged || !res1.Reauthenticated {
			t.Fatalf("unexpected res1: %+v", res1)
		}
		if !reflect.DeepEqual(seenInFlightDates, []string{"2026-12-08", "2026-12-09"}) {
			t.Fatalf("seenInFlightDates = %v, want [2026-12-08 2026-12-09]", seenInFlightDates)
		}

		rec, err := store.LoadRefreshRecord()
		if err != nil {
			t.Fatalf("LoadRefreshRecord: %v", err)
		}
		if rec == nil || rec.TokyoDate != "2026-12-09" || rec.Status != state.StatusAcknowledged {
			t.Fatalf("unexpected saved record: %+v", rec)
		}
		if gotAttemptDate := clock.TokyoDate(rec.AttemptedAt); gotAttemptDate != rec.TokyoDate {
			t.Fatalf("clock.TokyoDate(rec.AttemptedAt) = %q, want %q", gotAttemptDate, rec.TokyoDate)
		}

		res2, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("second Run unexpected error: %v", err)
		}
		if res2.Outcome != runner.OutcomeSkippedAlreadyAcknowledged {
			t.Fatalf("res2.Outcome = %q, want %q", res2.Outcome, runner.OutcomeSkippedAlreadyAcknowledged)
		}
		if client.refreshCalls != 2 {
			t.Fatalf("client.refreshCalls = %d, want 2 (1 expired + 1 retry)", client.refreshCalls)
		}
	})

	t.Run("crosses_midnight_during_retry_reauth_new_date_already_acknowledged_skips_retry_post", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC))
		store := state.NewStore(dir)
		ackAt := time.Date(2026, 12, 8, 15, 0, 1, 0, time.UTC) // 2026-12-09 00:00:01 JST
		if err := store.SaveRefreshRecord(state.RefreshRecord{
			TokyoDate:      "2026-12-09",
			Status:         state.StatusAcknowledged,
			AttemptedAt:    ackAt.Add(-time.Second),
			AcknowledgedAt: &ackAt,
			AckSummary:     "already-done-for-new-day",
		}); err != nil {
			t.Fatalf("seed refresh record: %v", err)
		}

		client := &mockMFClient{
			refreshResults: []mockRefreshResult{
				{err: mfclient.ErrSessionExpired},
			},
			onSignIn: func() {
				// Before SignIn runs, attempt 1's in_flight record must already be rolled back.
				rec, err := store.LoadRefreshRecord()
				if err != nil {
					t.Errorf("LoadRefreshRecord during SignIn: %v", err)
					return
				}
				if rec == nil || rec.TokyoDate != "2026-12-09" || rec.Status != state.StatusAcknowledged {
					t.Errorf("expected restored 2026-12-09 acknowledged record during SignIn, got %+v", rec)
				}
				clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
			},
		}

		r, _ := newTestRunner(t, dir, client, clk, nil, true)
		res, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("Run unexpected error: %v", err)
		}
		if res.TokyoDate != "2026-12-09" || res.Outcome != runner.OutcomeSkippedAlreadyAcknowledged || !res.Reauthenticated {
			t.Fatalf("unexpected res: %+v", res)
		}
		if res.AckSummary != "already-done-for-new-day" {
			t.Fatalf("AckSummary = %q, want %q", res.AckSummary, "already-done-for-new-day")
		}
		if client.refreshCalls != 1 {
			t.Fatalf("client.refreshCalls = %d, want 1 (0 retry POSTs)", client.refreshCalls)
		}
	})
}

func TestRunClientFactoryLoadsCookiesUnderLock(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	store := state.NewStore(dir)

	wantCookies := []state.StoredCookie{
		{Name: "_mf_session", Value: "factory-loaded-cookie", Domain: "moneyforward.com", Path: "/"},
	}
	if err := store.Cookies().Save(wantCookies); err != nil {
		t.Fatalf("Cookies().Save: %v", err)
	}

	var gotFactoryCookies []state.StoredCookie
	var lockHeldInFactory bool
	client := &mockMFClient{cookies: wantCookies}

	r, err := runner.New(runner.Config{
		Store: store,
		ClientFactory: func(initialCookies []state.StoredCookie) (runner.MFClient, error) {
			gotFactoryCookies = append([]state.StoredCookie(nil), initialCookies...)
			if _, lockErr := state.TryAcquireLock(dir); errors.Is(lockErr, state.ErrLocked) {
				lockHeldInFactory = true
			}
			return client, nil
		},
		Creds: mockCredsStore{},
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	res, runErr := r.Run(t.Context())
	if runErr != nil {
		t.Fatalf("Run unexpected error: %v", runErr)
	}
	if res.Outcome != runner.OutcomeAcknowledged || res.Reauthenticated {
		t.Fatalf("unexpected res: %+v", res)
	}
	if !lockHeldInFactory {
		t.Fatal("expected state directory lock to be held when ClientFactory loaded cookies")
	}
	if !reflect.DeepEqual(gotFactoryCookies, wantCookies) {
		t.Fatalf("factory received cookies = %+v, want %+v", gotFactoryCookies, wantCookies)
	}
	if !reflect.DeepEqual(client.calls, []string{"CheckSession", "RequestBulkRefresh"}) {
		t.Fatalf("client calls = %v, want [CheckSession RequestBulkRefresh]", client.calls)
	}
}

type resettableMockMFClient struct {
	*mockMFClient
	resetCalls int
	resetArgs  [][]state.StoredCookie
}

func (m *resettableMockMFClient) ResetCookies(cookies []state.StoredCookie) error {
	m.resetCalls++
	cp := make([]state.StoredCookie, len(cookies))
	copy(cp, cookies)
	m.resetArgs = append(m.resetArgs, cp)
	m.cookies = cp
	return nil
}

func TestCheckLoginResetsCookiesAndPreservesExistingOnFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	store := state.NewStore(dir)

	origCookies := []state.StoredCookie{
		{Name: "_mf_session", Value: "existing-valid-cookie", Domain: "moneyforward.com", Path: "/"},
	}
	if err := store.Cookies().Save(origCookies); err != nil {
		t.Fatalf("Cookies().Save: %v", err)
	}

	baseClient := &mockMFClient{
		cookies:    append([]state.StoredCookie(nil), origCookies...),
		signInErrs: []error{mfclient.ErrInvalidCredentials},
	}
	client := &resettableMockMFClient{mockMFClient: baseClient}

	r, _ := newTestRunner(t, dir, client, clk, nil, true)
	err := r.CheckLogin(t.Context())
	if !errors.Is(err, mfclient.ErrInvalidCredentials) {
		t.Fatalf("CheckLogin error = %v, want ErrInvalidCredentials", err)
	}
	if client.resetCalls != 1 {
		t.Fatalf("ResetCookies calls = %d, want 1", client.resetCalls)
	}
	if len(client.resetArgs[0]) != 0 {
		t.Fatalf("ResetCookies arg = %+v, want empty slice", client.resetArgs[0])
	}

	loaded, loadErr := store.Cookies().Load()
	if loadErr != nil {
		t.Fatalf("Cookies().Load: %v", loadErr)
	}
	if !reflect.DeepEqual(loaded, origCookies) {
		t.Fatalf("cookies.json changed on failed CheckLogin: got %+v, want %+v", loaded, origCookies)
	}
}

type triggerDeadlineContext struct {
	parent context.Context
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	err    error
}

func newTriggerDeadlineContext(parent context.Context) (ctx context.Context, trigger, cleanup func()) {
	c := &triggerDeadlineContext{
		parent: parent,
		done:   make(chan struct{}),
	}
	stop := context.AfterFunc(parent, func() {
		c.complete(parent.Err())
	})
	trigger = func() {
		c.complete(context.DeadlineExceeded)
	}
	cleanup = func() {
		stop()
		c.complete(context.Canceled)
	}
	return c, trigger, cleanup
}

func (c *triggerDeadlineContext) complete(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = err
		c.mu.Unlock()
		close(c.done)
	})
}

func (c *triggerDeadlineContext) Deadline() (time.Time, bool) {
	return c.parent.Deadline()
}

func (c *triggerDeadlineContext) Done() <-chan struct{} {
	return c.done
}

func (c *triggerDeadlineContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *triggerDeadlineContext) Value(key any) any {
	return c.parent.Value(key)
}

func TestRunRefreshTimeoutStillDeliversWebhookAlertAndBlocksSameDayRetry(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	today := clock.TokyoDate(clk.Now())
	store := state.NewStore(dir)

	var (
		refreshCalls    atomic.Int32
		refreshOnce     sync.Once
		refreshReceived = make(chan struct{})
	)
	mfMux := http.NewServeMux()
	mfMux.HandleFunc("GET /accounts", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="csrf-1"></head><body data-mf-authenticated="true"><div id="accounts_summary">OK</div></body></html>`))
	})
	mfMux.HandleFunc("POST /accounts/refresh_all", func(_ http.ResponseWriter, r *http.Request) {
		refreshCalls.Add(1)
		refreshOnce.Do(func() {
			close(refreshReceived)
		})
		<-r.Context().Done()
	})
	mfSrv := httptest.NewTLSServer(mfMux)
	defer mfSrv.Close()

	var (
		webhookMu     sync.Mutex
		webhookAlerts []alert.Alert
	)
	webhookSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read webhook body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var a alert.Alert
		if err := json.Unmarshal(body, &a); err != nil {
			t.Errorf("decode webhook alert: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		webhookMu.Lock()
		webhookAlerts = append(webhookAlerts, a)
		webhookMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer webhookSrv.Close()

	client, err := mfclient.New(mfclient.Config{
		Endpoints:  mfclient.Endpoints{BaseURL: mfSrv.URL},
		HTTPClient: mfSrv.Client(),
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("mfclient.New: %v", err)
	}

	notifier := alert.NewDedupNotifier(
		alert.NewWebhookNotifier(webhookSrv.URL, webhookSrv.Client()),
		&runner.AlertStateAdapter{Store: store},
		nil,
		clk.Now,
	)

	r, err := runner.New(runner.Config{
		Store:           store,
		Client:          client,
		Creds:           mockCredsStore{},
		Clock:           clk,
		Notifier:        notifier,
		HasSavedSession: true,
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	runCtx, triggerTimeout, cleanup := newTriggerDeadlineContext(t.Context())
	defer cleanup()

	runDone := make(chan struct{})
	triggerDone := make(chan struct{})
	go func() {
		defer close(triggerDone)
		select {
		case <-refreshReceived:
			triggerTimeout()
		case <-runDone:
		}
	}()

	res1, err1 := r.Run(runCtx)
	close(runDone)
	<-triggerDone
	cleanup()
	if !errors.Is(err1, runner.ErrOutcomeUnknown) {
		t.Fatalf("Run error = %v, want ErrOutcomeUnknown", err1)
	}
	if !errors.Is(err1, mfclient.ErrTransportInterrupted) {
		t.Fatalf("Run error = %v, want mfclient.ErrTransportInterrupted", err1)
	}
	if !errors.Is(err1, context.DeadlineExceeded) {
		t.Fatalf("Run error = %v, want context.DeadlineExceeded", err1)
	}
	if res1.Outcome != runner.OutcomeBlockedUnknown {
		t.Fatalf("Outcome = %q, want %q", res1.Outcome, runner.OutcomeBlockedUnknown)
	}

	rec, loadErr := store.LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord: %v", loadErr)
	}
	if rec == nil || rec.Status != state.StatusOutcomeUnknown || rec.LastErrorCategory != "transport_interrupted" {
		t.Fatalf("unexpected refresh-state.json record: %+v", rec)
	}

	webhookMu.Lock()
	gotCount1 := len(webhookAlerts)
	var gotKey1 string
	if gotCount1 > 0 {
		gotKey1 = webhookAlerts[0].Key
	}
	webhookMu.Unlock()
	if gotCount1 != 1 {
		t.Fatalf("webhook alert count = %d, want 1", gotCount1)
	}
	if gotKey1 != "outcome_unknown:"+today {
		t.Fatalf("webhook alert key = %q, want %q", gotKey1, "outcome_unknown:"+today)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refresh POST count = %d, want 1", refreshCalls.Load())
	}

	// Second same-day run remains blocked, deduplicates alert, and issues no further POST.
	res2, err2 := r.Run(t.Context())
	if !errors.Is(err2, runner.ErrOutcomeUnknown) {
		t.Fatalf("second Run error = %v, want ErrOutcomeUnknown", err2)
	}
	if res2.Outcome != runner.OutcomeBlockedUnknown {
		t.Fatalf("second Outcome = %q, want %q", res2.Outcome, runner.OutcomeBlockedUnknown)
	}

	webhookMu.Lock()
	gotCount2 := len(webhookAlerts)
	webhookMu.Unlock()
	if gotCount2 != 1 {
		t.Fatalf("webhook alert count after second run = %d, want 1 (deduplicated)", gotCount2)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refresh POST count after second run = %d, want 1", refreshCalls.Load())
	}
}

func TestRunCorruptAlertStateStillDeliversAlertAndLogsPersistenceError(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	store := state.NewStore(dir)

	if err := os.WriteFile(filepath.Join(dir, "alert-state.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt alert-state.json: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	spy := &spyNotifier{}
	notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: store}, nil, clk.Now)
	client := &mockMFClient{
		signInErrs: []error{mfclient.ErrInvalidCredentials},
	}

	r, err := runner.New(runner.Config{
		Store:           store,
		Client:          client,
		Creds:           mockCredsStore{},
		Clock:           clk,
		Notifier:        notifier,
		Logger:          logger,
		HasSavedSession: false,
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	res, runErr := r.Run(t.Context())
	if !errors.Is(runErr, mfclient.ErrInvalidCredentials) {
		t.Fatalf("Run error = %v, want ErrInvalidCredentials", runErr)
	}
	if res.Outcome != runner.OutcomeFailed {
		t.Fatalf("Outcome = %q, want %q", res.Outcome, runner.OutcomeFailed)
	}
	if len(spy.alerts) != 1 || spy.alerts[0].Key != "auth_invalid_credentials" {
		t.Fatalf("expected alert to be delivered despite corrupt state, got %+v", spy.alerts)
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "alert delivered, but alert state persistence failed") {
		t.Fatalf("expected persistence warning in logs, got: %s", logs)
	}

	healed, loadErr := store.LoadAlertState()
	if loadErr != nil {
		t.Fatalf("expected alert-state.json to be healed after delivery, got LoadAlertState err: %v", loadErr)
	}
	if !healed.Active || healed.Key != "auth_invalid_credentials" {
		t.Fatalf("unexpected healed alert state: %+v", healed)
	}
}

func TestRunInFlightSyncDirFailureBlocksAndRecoversSafely(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	today := clock.TokyoDate(clk.Now())
	syncSentinel := errors.New("injected parent dir sync failure")

	var injectSyncFail atomic.Bool
	injectSyncFail.Store(true)

	store := state.NewStoreWithHooks(dir, &state.WriteHooks{
		SyncDir: func(string) error {
			if injectSyncFail.Load() {
				return syncSentinel
			}
			return nil
		},
	})

	spy := &spyNotifier{}
	// Use an in-memory alert store so alert-state saves are unaffected by the SyncDir fault on refresh-state.
	alertStore := state.NewStore(t.TempDir())
	notifier := alert.NewDedupNotifier(spy, &runner.AlertStateAdapter{Store: alertStore}, nil, clk.Now)
	client := &mockMFClient{}

	r, err := runner.New(runner.Config{
		Store:           store,
		Client:          client,
		Creds:           mockCredsStore{},
		Clock:           clk,
		Notifier:        notifier,
		HasSavedSession: true,
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	res1, err1 := r.Run(t.Context())
	if !errors.Is(err1, syncSentinel) {
		t.Fatalf("Run error = %v, want errors.Is(_, %v)", err1, syncSentinel)
	}
	if res1.Outcome != runner.OutcomeFailed {
		t.Fatalf("Outcome = %q, want %q", res1.Outcome, runner.OutcomeFailed)
	}
	if client.refreshCalls != 0 {
		t.Fatalf("client.refreshCalls = %d, want 0", client.refreshCalls)
	}
	if len(spy.alerts) != 1 || spy.alerts[0].Key != "state_save_failed" {
		t.Fatalf("expected state_save_failed alert, got %+v", spy.alerts)
	}

	rec, loadErr := store.LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord after SyncDir failure: %v", loadErr)
	}
	if rec == nil || rec.Status != state.StatusInFlight || rec.TokyoDate != today {
		t.Fatalf("refresh-state.json = %+v, want valid StatusInFlight for %s", rec, today)
	}

	// Clearing the sync fault allows the next same-day Run to safely promote in_flight to outcome_unknown.
	injectSyncFail.Store(false)
	res2, err2 := r.Run(t.Context())
	if !errors.Is(err2, runner.ErrOutcomeUnknown) {
		t.Fatalf("recovery Run error = %v, want ErrOutcomeUnknown", err2)
	}
	if res2.Outcome != runner.OutcomeBlockedUnknown {
		t.Fatalf("recovery Outcome = %q, want %q", res2.Outcome, runner.OutcomeBlockedUnknown)
	}
	if client.refreshCalls != 0 {
		t.Fatalf("client.refreshCalls after recovery = %d, want 0", client.refreshCalls)
	}

	rec2, loadErr2 := store.LoadRefreshRecord()
	if loadErr2 != nil {
		t.Fatalf("LoadRefreshRecord after recovery: %v", loadErr2)
	}
	if rec2 == nil || rec2.Status != state.StatusOutcomeUnknown || rec2.LastErrorCategory != "process_interrupted" {
		t.Fatalf("recovered record = %+v, want StatusOutcomeUnknown/process_interrupted", rec2)
	}

	// Advancing to the next Tokyo date succeeds with 1 POST.
	clk.Advance(24 * time.Hour)
	res3, err3 := r.Run(t.Context())
	if err3 != nil {
		t.Fatalf("next-day Run error: %v", err3)
	}
	if res3.Outcome != runner.OutcomeAcknowledged {
		t.Fatalf("next-day Outcome = %q, want %q", res3.Outcome, runner.OutcomeAcknowledged)
	}
	if client.refreshCalls != 1 {
		t.Fatalf("client.refreshCalls after next-day run = %d, want 1", client.refreshCalls)
	}
}

func TestRunMidnightRolloverDuringInFlightPersistence(t *testing.T) {
	t.Parallel()

	t.Run("rolls_over_during_initial_in_flight_write_restores_prior_and_retries_for_new_day", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		// 2026-12-08 14:59:55 UTC == 2026-12-08 23:59:55 JST.
		clk := clock.NewFixed(time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC))

		// Seed a prior 2026-12-07 acknowledged record so we can observe it being restored
		// before preparing the 2026-12-09 attempt.
		priorAckAt := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		priorRec := state.RefreshRecord{
			TokyoDate:      "2026-12-07",
			Status:         state.StatusAcknowledged,
			AttemptedAt:    priorAckAt.Add(-time.Second),
			AcknowledgedAt: &priorAckAt,
			AckSummary:     "prior-day-ack",
		}
		if err := state.NewStore(dir).SaveRefreshRecord(priorRec); err != nil {
			t.Fatalf("seed prior refresh record: %v", err)
		}

		type writtenRecord struct {
			tokyoDate string
			status    state.RefreshStatus
		}
		var (
			writeCount int
			writes     []writtenRecord
			seenBefore string
		)
		store := state.NewStoreWithHooks(dir, &state.WriteHooks{
			BeforeRename: func(tmpPath, targetPath string) error {
				if filepath.Base(targetPath) != "refresh-state.json" {
					return nil
				}
				raw, readErr := os.ReadFile(tmpPath)
				if readErr != nil {
					return readErr
				}
				var rec state.RefreshRecord
				if unmarshalErr := json.Unmarshal(raw, &rec); unmarshalErr != nil {
					return unmarshalErr
				}
				writes = append(writes, writtenRecord{tokyoDate: rec.TokyoDate, status: rec.Status})
				writeCount++
				if writeCount == 1 {
					// Advance clock across 00:00 JST during the first in_flight write.
					clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
				}
				if writeCount == 3 {
					// On write 3 (new day's in_flight), targetPath must hold the restored priorRec.
					curRaw, curErr := os.ReadFile(targetPath)
					if curErr != nil {
						return curErr
					}
					var cur state.RefreshRecord
					if unmarshalErr := json.Unmarshal(curRaw, &cur); unmarshalErr != nil {
						return unmarshalErr
					}
					seenBefore = cur.TokyoDate + ":" + string(cur.Status)
				}
				return nil
			},
		})

		var inFlightOnRefresh []string
		client := &mockMFClient{
			onRefresh: func() {
				rec, loadErr := store.LoadRefreshRecord()
				if loadErr != nil {
					t.Errorf("LoadRefreshRecord during refresh: %v", loadErr)
					return
				}
				if rec != nil {
					inFlightOnRefresh = append(inFlightOnRefresh, rec.TokyoDate+":"+string(rec.Status))
				}
			},
		}

		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		res1, err1 := r.Run(t.Context())
		if err1 != nil {
			t.Fatalf("first Run error: %v", err1)
		}
		if res1.TokyoDate != "2026-12-09" || res1.Outcome != runner.OutcomeAcknowledged {
			t.Fatalf("res1 = %+v, want TokyoDate=2026-12-09 Outcome=acknowledged", res1)
		}
		wantWrites := []writtenRecord{
			{tokyoDate: "2026-12-08", status: state.StatusInFlight},
			{tokyoDate: "2026-12-07", status: state.StatusAcknowledged},
			{tokyoDate: "2026-12-09", status: state.StatusInFlight},
			{tokyoDate: "2026-12-09", status: state.StatusAcknowledged},
		}
		if !reflect.DeepEqual(writes, wantWrites) {
			t.Fatalf("refresh-state writes = %+v, want %+v", writes, wantWrites)
		}
		if seenBefore != "2026-12-07:acknowledged" {
			t.Fatalf("targetPath before 2026-12-09 in_flight = %q, want 2026-12-07:acknowledged", seenBefore)
		}
		if !reflect.DeepEqual(inFlightOnRefresh, []string{"2026-12-09:in_flight"}) {
			t.Fatalf("inFlightOnRefresh = %v, want [2026-12-09:in_flight]", inFlightOnRefresh)
		}

		saved, loadErr := store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if saved == nil || saved.TokyoDate != "2026-12-09" || saved.Status != state.StatusAcknowledged {
			t.Fatalf("saved record = %+v, want 2026-12-09 acknowledged", saved)
		}

		// Same-day rerun on 2026-12-09 skips without another POST.
		res2, err2 := r.Run(t.Context())
		if err2 != nil {
			t.Fatalf("second Run error: %v", err2)
		}
		if res2.Outcome != runner.OutcomeSkippedAlreadyAcknowledged || res2.TokyoDate != "2026-12-09" {
			t.Fatalf("res2 = %+v, want skipped_already_acknowledged for 2026-12-09", res2)
		}
		if client.refreshCalls != 1 {
			t.Fatalf("client.refreshCalls = %d, want 1 total across both runs", client.refreshCalls)
		}
	})

	t.Run("rolls_over_during_in_flight_write_when_new_day_already_acknowledged_skips_post", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC))
		ackAt := time.Date(2026, 12, 8, 15, 0, 1, 0, time.UTC) // 2026-12-09 00:00:01 JST
		if err := state.NewStore(dir).SaveRefreshRecord(state.RefreshRecord{
			TokyoDate:      "2026-12-09",
			Status:         state.StatusAcknowledged,
			AttemptedAt:    ackAt.Add(-time.Second),
			AcknowledgedAt: &ackAt,
			AckSummary:     "new-day-already-ack",
		}); err != nil {
			t.Fatalf("seed refresh record: %v", err)
		}

		var rolledOver bool
		store := state.NewStoreWithHooks(dir, &state.WriteHooks{
			BeforeRename: func(_, targetPath string) error {
				if filepath.Base(targetPath) == "refresh-state.json" && !rolledOver {
					rolledOver = true
					clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
				}
				return nil
			},
		})

		client := &mockMFClient{}
		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		res, runErr := r.Run(t.Context())
		if runErr != nil {
			t.Fatalf("Run error: %v", runErr)
		}
		if res.TokyoDate != "2026-12-09" || res.Outcome != runner.OutcomeSkippedAlreadyAcknowledged {
			t.Fatalf("res = %+v, want skipped_already_acknowledged for 2026-12-09", res)
		}
		if res.AckSummary != "new-day-already-ack" {
			t.Fatalf("AckSummary = %q, want %q", res.AckSummary, "new-day-already-ack")
		}
		if client.refreshCalls != 0 {
			t.Fatalf("client.refreshCalls = %d, want 0", client.refreshCalls)
		}

		saved, loadErr := store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if saved == nil || saved.TokyoDate != "2026-12-09" || saved.Status != state.StatusAcknowledged || saved.AckSummary != "new-day-already-ack" {
			t.Fatalf("saved record = %+v, want restored 2026-12-09 acknowledged", saved)
		}
	})

	t.Run("rolls_over_during_authenticated_retry_in_flight_write", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 14, 59, 55, 0, time.UTC))

		var refreshWriteCount int
		store := state.NewStoreWithHooks(dir, &state.WriteHooks{
			BeforeRename: func(_, targetPath string) error {
				if filepath.Base(targetPath) != "refresh-state.json" {
					return nil
				}
				refreshWriteCount++
				// Write 1 is initial in_flight (2026-12-08); write 2 is retry in_flight (2026-12-08).
				if refreshWriteCount == 2 {
					clk.Advance(10 * time.Second) // 2026-12-09 00:00:05 JST
				}
				return nil
			},
		})

		var inFlightDatesOnRefresh []string
		client := &mockMFClient{
			refreshResults: []mockRefreshResult{
				{err: mfclient.ErrSessionExpired},
				{ack: mfclient.RefreshAck{Status: "retry-ok", AccountsUpdating: true}},
			},
			onRefresh: func() {
				rec, loadErr := store.LoadRefreshRecord()
				if loadErr != nil {
					t.Errorf("LoadRefreshRecord during refresh: %v", loadErr)
					return
				}
				if rec != nil {
					inFlightDatesOnRefresh = append(inFlightDatesOnRefresh, rec.TokyoDate)
				}
			},
		}

		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		res1, err1 := r.Run(t.Context())
		if err1 != nil {
			t.Fatalf("first Run error: %v", err1)
		}
		if res1.TokyoDate != "2026-12-09" || res1.Outcome != runner.OutcomeAcknowledged || !res1.Reauthenticated {
			t.Fatalf("res1 = %+v, want acknowledged/reauthenticated for 2026-12-09", res1)
		}
		if !reflect.DeepEqual(inFlightDatesOnRefresh, []string{"2026-12-08", "2026-12-09"}) {
			t.Fatalf("inFlightDatesOnRefresh = %v, want [2026-12-08 2026-12-09]", inFlightDatesOnRefresh)
		}

		saved, loadErr := store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if saved == nil || saved.TokyoDate != "2026-12-09" || saved.Status != state.StatusAcknowledged {
			t.Fatalf("saved record = %+v, want 2026-12-09 acknowledged", saved)
		}

		res2, err2 := r.Run(t.Context())
		if err2 != nil {
			t.Fatalf("second Run error: %v", err2)
		}
		if res2.Outcome != runner.OutcomeSkippedAlreadyAcknowledged || res2.TokyoDate != "2026-12-09" {
			t.Fatalf("res2 = %+v, want skipped_already_acknowledged for 2026-12-09", res2)
		}
		if client.refreshCalls != 2 {
			t.Fatalf("client.refreshCalls = %d, want 2 (initial expired + 1 retry)", client.refreshCalls)
		}
	})
}

func TestRunCancellationBeforeVsDuringRefreshDispatch(t *testing.T) {
	t.Parallel()

	t.Run("canceled_during_in_flight_write_without_prior_record_removes_state_and_allows_retry", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		runCtx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var cancelOnce atomic.Bool
		store := state.NewStoreWithHooks(dir, &state.WriteHooks{
			BeforeRename: func(_, targetPath string) error {
				if filepath.Base(targetPath) == "refresh-state.json" && cancelOnce.CompareAndSwap(false, true) {
					cancel()
				}
				return nil
			},
		})
		client := &mockMFClient{}

		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		res1, err1 := r.Run(runCtx)
		if !errors.Is(err1, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err1)
		}
		if errors.Is(err1, runner.ErrOutcomeUnknown) {
			t.Fatalf("Run error = %v, must NOT wrap ErrOutcomeUnknown", err1)
		}
		if res1.Outcome != runner.OutcomeFailed {
			t.Fatalf("Outcome = %q, want %q", res1.Outcome, runner.OutcomeFailed)
		}
		if client.refreshCalls != 0 {
			t.Fatalf("client.refreshCalls = %d, want 0", client.refreshCalls)
		}

		rec, loadErr := store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if rec != nil {
			t.Fatalf("expected refresh-state.json to be removed, got %+v", rec)
		}
		if _, statErr := os.Stat(filepath.Join(dir, "refresh-state.json")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("refresh-state.json stat error = %v, want os.ErrNotExist", statErr)
		}

		// Subsequent same-day Run with a live context succeeds with 1 POST.
		res2, err2 := r.Run(t.Context())
		if err2 != nil {
			t.Fatalf("subsequent Run error: %v", err2)
		}
		if res2.Outcome != runner.OutcomeAcknowledged {
			t.Fatalf("subsequent Outcome = %q, want %q", res2.Outcome, runner.OutcomeAcknowledged)
		}
		if client.refreshCalls != 1 {
			t.Fatalf("client.refreshCalls = %d, want 1", client.refreshCalls)
		}
	})

	t.Run("canceled_during_in_flight_sync_dir_restores_prior_record", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		priorAckAt := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		priorRec := state.RefreshRecord{
			TokyoDate:      "2026-12-07",
			Status:         state.StatusAcknowledged,
			AttemptedAt:    priorAckAt.Add(-time.Second),
			AcknowledgedAt: &priorAckAt,
			AckSummary:     "yesterday-ok",
		}
		if err := state.NewStore(dir).SaveRefreshRecord(priorRec); err != nil {
			t.Fatalf("seed prior refresh record: %v", err)
		}

		runCtx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var cancelOnce atomic.Bool
		store := state.NewStoreWithHooks(dir, &state.WriteHooks{
			SyncDir: func(string) error {
				if cancelOnce.CompareAndSwap(false, true) {
					cancel()
				}
				return nil
			},
		})
		client := &mockMFClient{}

		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		res1, err1 := r.Run(runCtx)
		if !errors.Is(err1, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err1)
		}
		if errors.Is(err1, runner.ErrOutcomeUnknown) {
			t.Fatalf("Run error = %v, must NOT wrap ErrOutcomeUnknown", err1)
		}
		if res1.Outcome != runner.OutcomeFailed {
			t.Fatalf("Outcome = %q, want %q", res1.Outcome, runner.OutcomeFailed)
		}
		if client.refreshCalls != 0 {
			t.Fatalf("client.refreshCalls = %d, want 0", client.refreshCalls)
		}

		loaded, loadErr := store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if loaded == nil || !reflect.DeepEqual(*loaded, priorRec) {
			t.Fatalf("loaded record = %+v, want restored prior record %+v", loaded, priorRec)
		}

		res2, err2 := r.Run(t.Context())
		if err2 != nil {
			t.Fatalf("subsequent Run error: %v", err2)
		}
		if res2.Outcome != runner.OutcomeAcknowledged {
			t.Fatalf("subsequent Outcome = %q, want %q", res2.Outcome, runner.OutcomeAcknowledged)
		}
		if client.refreshCalls != 1 {
			t.Fatalf("client.refreshCalls = %d, want 1", client.refreshCalls)
		}
	})

	t.Run("canceled_during_authenticated_retry_in_flight_write_skips_retry_post_and_restores_prior", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		priorAckAt := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		priorRec := state.RefreshRecord{
			TokyoDate:      "2026-12-07",
			Status:         state.StatusAcknowledged,
			AttemptedAt:    priorAckAt.Add(-time.Second),
			AcknowledgedAt: &priorAckAt,
			AckSummary:     "yesterday-ok",
		}
		if err := state.NewStore(dir).SaveRefreshRecord(priorRec); err != nil {
			t.Fatalf("seed prior refresh record: %v", err)
		}

		runCtx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var refreshWriteCount int
		store := state.NewStoreWithHooks(dir, &state.WriteHooks{
			BeforeRename: func(_, targetPath string) error {
				if filepath.Base(targetPath) != "refresh-state.json" {
					return nil
				}
				refreshWriteCount++
				// Write 1: initial in_flight, Write 2: restore priorRec after ErrSessionExpired,
				// Write 3: retry in_flight. Cancel during the retry in_flight write.
				if refreshWriteCount == 3 {
					cancel()
				}
				return nil
			},
		})
		client := &mockMFClient{
			refreshResults: []mockRefreshResult{
				{err: mfclient.ErrSessionExpired},
			},
		}

		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		res, runErr := r.Run(runCtx)
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", runErr)
		}
		if errors.Is(runErr, runner.ErrOutcomeUnknown) {
			t.Fatalf("Run error = %v, must NOT wrap ErrOutcomeUnknown", runErr)
		}
		if res.Outcome != runner.OutcomeFailed || !res.Reauthenticated {
			t.Fatalf("res = %+v, want OutcomeFailed with Reauthenticated=true", res)
		}
		if client.refreshCalls != 1 {
			t.Fatalf("client.refreshCalls = %d, want 1 (0 retry POSTs)", client.refreshCalls)
		}

		loaded, loadErr := store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if loaded == nil || !reflect.DeepEqual(*loaded, priorRec) {
			t.Fatalf("loaded record = %+v, want restored prior record %+v", loaded, priorRec)
		}
	})

	t.Run("canceled_during_RequestBulkRefresh_persists_outcome_unknown_and_blocks_retries", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		today := clock.TokyoDate(clk.Now())
		store := state.NewStore(dir)

		runCtx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var refreshCalls atomic.Int32
		refreshEntered := make(chan struct{})
		mfMux := http.NewServeMux()
		mfMux.HandleFunc("GET /accounts", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="csrf-1"></head><body data-mf-authenticated="true"><div id="accounts_summary">OK</div></body></html>`))
		})
		mfMux.HandleFunc("POST /accounts/refresh_all", func(_ http.ResponseWriter, r *http.Request) {
			if refreshCalls.Add(1) == 1 {
				close(refreshEntered)
			}
			<-r.Context().Done()
		})
		mfSrv := httptest.NewTLSServer(mfMux)
		defer mfSrv.Close()

		client, err := mfclient.New(mfclient.Config{
			Endpoints:  mfclient.Endpoints{BaseURL: mfSrv.URL},
			HTTPClient: mfSrv.Client(),
			Clock:      clk,
		})
		if err != nil {
			t.Fatalf("mfclient.New: %v", err)
		}

		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		go func() {
			<-refreshEntered
			cancel()
		}()

		res1, err1 := r.Run(runCtx)
		if !errors.Is(err1, runner.ErrOutcomeUnknown) {
			t.Fatalf("Run error = %v, want ErrOutcomeUnknown", err1)
		}
		if !errors.Is(err1, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err1)
		}
		if res1.Outcome != runner.OutcomeBlockedUnknown {
			t.Fatalf("Outcome = %q, want %q", res1.Outcome, runner.OutcomeBlockedUnknown)
		}

		rec, loadErr := store.LoadRefreshRecord()
		if loadErr != nil {
			t.Fatalf("LoadRefreshRecord: %v", loadErr)
		}
		if rec == nil || rec.TokyoDate != today || rec.Status != state.StatusOutcomeUnknown {
			t.Fatalf("refresh-state.json = %+v, want outcome_unknown for %s", rec, today)
		}

		res2, err2 := r.Run(t.Context())
		if !errors.Is(err2, runner.ErrOutcomeUnknown) {
			t.Fatalf("second Run error = %v, want ErrOutcomeUnknown", err2)
		}
		if res2.Outcome != runner.OutcomeBlockedUnknown {
			t.Fatalf("second Outcome = %q, want %q", res2.Outcome, runner.OutcomeBlockedUnknown)
		}
		if refreshCalls.Load() != 1 {
			t.Fatalf("refresh POST count = %d, want 1", refreshCalls.Load())
		}
	})
}

func TestEndpointTargetBindingAndLegacyCompatibility(t *testing.T) {
	t.Parallel()

	t.Run("runner.New rejects invalid Target", func(t *testing.T) {
		t.Parallel()

		store := state.NewStore(t.TempDir())
		_, err := runner.New(runner.Config{
			Store:  store,
			Client: &mockMFClient{},
			Creds:  mockCredsStore{},
			Target: state.EndpointTarget{BaseURL: "ftp://invalid.example.test"},
		})
		if err == nil {
			t.Fatal("runner.New with invalid Target = nil, want error")
		}
	})

	mismatchCases := []struct {
		name    string
		targetA state.EndpointTarget
		targetB state.EndpointTarget
	}{
		{
			name: "different BaseURL",
			targetA: state.EndpointTarget{
				BaseURL:   "https://app-a.example.test",
				IDBaseURL: "https://id.example.test",
			},
			targetB: state.EndpointTarget{
				BaseURL:   "https://app-b.example.test",
				IDBaseURL: "https://id.example.test",
			},
		},
		{
			name: "different mount prefixes",
			targetA: state.EndpointTarget{
				BaseURL:   "https://shared.example.test/app-a",
				IDBaseURL: "https://shared.example.test/app-a",
			},
			targetB: state.EndpointTarget{
				BaseURL:   "https://shared.example.test/app-b",
				IDBaseURL: "https://shared.example.test/app-b",
			},
		},
		{
			name: "different IDBaseURL",
			targetA: state.EndpointTarget{
				BaseURL:   "https://app.example.test",
				IDBaseURL: "https://id-a.example.test",
			},
			targetB: state.EndpointTarget{
				BaseURL:   "https://app.example.test",
				IDBaseURL: "https://id-b.example.test",
			},
		},
	}

	for _, tc := range mismatchCases {
		t.Run("mismatch_"+tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			store := state.NewStore(dir)
			clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			today := clock.TokyoDate(clk.Now())

			spyA := &spyNotifier{}
			clientA := &mockMFClient{}
			rA, err := runner.New(runner.Config{
				Store:           store,
				Client:          clientA,
				Creds:           mockCredsStore{},
				Clock:           clk,
				Notifier:        alert.NewDedupNotifier(spyA, &runner.AlertStateAdapter{Store: store}, nil, clk.Now),
				Target:          tc.targetA,
				HasSavedSession: true,
			})
			if err != nil {
				t.Fatalf("runner.New(A): %v", err)
			}

			resA, errA := rA.Run(t.Context())
			if errA != nil {
				t.Fatalf("rA.Run: %v", errA)
			}
			if resA.Outcome != runner.OutcomeAcknowledged {
				t.Fatalf("rA.Run Outcome = %q, want %q", resA.Outcome, runner.OutcomeAcknowledged)
			}

			origRec, err := store.LoadRefreshRecord()
			if err != nil {
				t.Fatalf("LoadRefreshRecord after A: %v", err)
			}
			normA, err := state.NormalizeEndpointTarget(tc.targetA.BaseURL, tc.targetA.IDBaseURL)
			if err != nil {
				t.Fatalf("NormalizeEndpointTarget(A): %v", err)
			}
			if origRec == nil || origRec.Target == nil || *origRec.Target != normA {
				t.Fatalf("origRec.Target = %+v, want %+v", origRec, normA)
			}

			// Reuse same state dir with target B on the same Tokyo date: must fail with
			// ErrEndpointMismatch BEFORE same-day skip, with 0 client calls and no state mutations.
			spyB := &spyNotifier{}
			clientB := &mockMFClient{}
			rB, err := runner.New(runner.Config{
				Store:           store,
				Client:          clientB,
				Creds:           mockCredsStore{},
				Clock:           clk,
				Notifier:        alert.NewDedupNotifier(spyB, &runner.AlertStateAdapter{Store: store}, nil, clk.Now),
				Target:          tc.targetB,
				HasSavedSession: true,
			})
			if err != nil {
				t.Fatalf("runner.New(B): %v", err)
			}

			resB, errB := rB.Run(t.Context())
			if !errors.Is(errB, runner.ErrEndpointMismatch) {
				t.Fatalf("rB.Run(same day) error = %v, want ErrEndpointMismatch", errB)
			}
			if resB.Outcome != runner.OutcomeFailed || resB.TokyoDate != today {
				t.Fatalf("rB.Run(same day) res = %+v, want OutcomeFailed for %s", resB, today)
			}
			if len(clientB.calls) != 0 {
				t.Fatalf("clientB.calls = %v, want 0 calls", clientB.calls)
			}
			if len(spyB.alerts) != 0 {
				t.Fatalf("spyB.alerts = %+v, want 0 alerts", spyB.alerts)
			}

			afterSameDay, err := store.LoadRefreshRecord()
			if err != nil {
				t.Fatalf("LoadRefreshRecord after B same-day: %v", err)
			}
			if !reflect.DeepEqual(afterSameDay, origRec) {
				t.Fatalf("refresh-state.json mutated on mismatch: got %+v, want %+v", afterSameDay, origRec)
			}
			if _, statErr := os.Stat(filepath.Join(dir, "alert-state.json")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("alert-state.json should remain absent on mismatch, stat err = %v", statErr)
			}

			// Even on the next Tokyo date, reusing target A's state dir with target B must fail.
			clk.Advance(24 * time.Hour)
			nextDay := clock.TokyoDate(clk.Now())
			resBNext, errBNext := rB.Run(t.Context())
			if !errors.Is(errBNext, runner.ErrEndpointMismatch) {
				t.Fatalf("rB.Run(next day) error = %v, want ErrEndpointMismatch", errBNext)
			}
			if resBNext.Outcome != runner.OutcomeFailed || resBNext.TokyoDate != nextDay {
				t.Fatalf("rB.Run(next day) res = %+v, want OutcomeFailed for %s", resBNext, nextDay)
			}
			if len(clientB.calls) != 0 {
				t.Fatalf("clientB.calls after next-day mismatch = %v, want 0 calls", clientB.calls)
			}
		})
	}

	t.Run("canonical equivalent target skips same-day duplicate", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		store := state.NewStore(dir)
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))

		client1 := &mockMFClient{}
		r1, err := runner.New(runner.Config{
			Store:           store,
			Client:          client1,
			Creds:           mockCredsStore{},
			Clock:           clk,
			Target:          state.EndpointTarget{BaseURL: "https://app.example.test/prefix", IDBaseURL: "https://id.example.test"},
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New(1): %v", err)
		}
		if res1, err1 := r1.Run(t.Context()); err1 != nil || res1.Outcome != runner.OutcomeAcknowledged {
			t.Fatalf("r1.Run = (%+v, %v), want OutcomeAcknowledged", res1, err1)
		}

		client2 := &mockMFClient{}
		r2, err := runner.New(runner.Config{
			Store:           store,
			Client:          client2,
			Creds:           mockCredsStore{},
			Clock:           clk,
			Target:          state.EndpointTarget{BaseURL: "HTTPS://APP.EXAMPLE.TEST:443/prefix/", IDBaseURL: "HTTPS://ID.EXAMPLE.TEST:443/"},
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New(2): %v", err)
		}
		res2, err2 := r2.Run(t.Context())
		if err2 != nil {
			t.Fatalf("r2.Run unexpected error: %v", err2)
		}
		if res2.Outcome != runner.OutcomeSkippedAlreadyAcknowledged {
			t.Fatalf("r2.Run Outcome = %q, want %q", res2.Outcome, runner.OutcomeSkippedAlreadyAcknowledged)
		}
		if len(client2.calls) != 0 {
			t.Fatalf("client2.calls = %v, want 0", client2.calls)
		}
	})

	t.Run("target persisted on in_flight and outcome_unknown", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		store := state.NewStore(dir)
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		target := state.EndpointTarget{
			BaseURL:   "https://app.example.test/mount",
			IDBaseURL: "https://id.example.test",
		}

		var observedInFlight *state.RefreshRecord
		client := &mockMFClient{
			refreshResults: []mockRefreshResult{
				{err: mfclient.ErrTransportInterrupted},
			},
			onRefresh: func() {
				rec, loadErr := store.LoadRefreshRecord()
				if loadErr == nil {
					observedInFlight = rec
				}
			},
		}
		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			Target:          target,
			HasSavedSession: true,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		res, runErr := r.Run(t.Context())
		if !errors.Is(runErr, runner.ErrOutcomeUnknown) || res.Outcome != runner.OutcomeBlockedUnknown {
			t.Fatalf("Run = (%+v, %v), want OutcomeBlockedUnknown + ErrOutcomeUnknown", res, runErr)
		}
		if observedInFlight == nil || observedInFlight.Status != state.StatusInFlight || observedInFlight.Target == nil || *observedInFlight.Target != target {
			t.Fatalf("observed in_flight record = %+v, want Target=%+v", observedInFlight, target)
		}

		finalRec, err := store.LoadRefreshRecord()
		if err != nil {
			t.Fatalf("LoadRefreshRecord: %v", err)
		}
		if finalRec == nil || finalRec.Status != state.StatusOutcomeUnknown || finalRec.Target == nil || *finalRec.Target != target {
			t.Fatalf("final outcome_unknown record = %+v, want Target=%+v", finalRec, target)
		}
	})

	t.Run("prepareRefreshAttempt detects endpoint mismatch before writing in_flight", func(t *testing.T) {
		t.Parallel()

		dir := t.TempDir()
		store := state.NewStore(dir)
		clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
		today := clock.TokyoDate(clk.Now())

		otherTarget := state.EndpointTarget{
			BaseURL:   "https://other.example.test",
			IDBaseURL: "https://other.example.test",
		}
		otherRec := state.RefreshRecord{
			TokyoDate:   today,
			Status:      state.StatusAcknowledged,
			AttemptedAt: clk.Now(),
			Target:      &otherTarget,
		}

		client := &mockMFClient{
			onSignIn: func() {
				// Simulate a mismatched record appearing before prepareRefreshAttempt loads refresh-state.json.
				if saveErr := store.SaveRefreshRecord(otherRec); saveErr != nil {
					t.Errorf("SaveRefreshRecord during SignIn: %v", saveErr)
				}
			},
		}
		r, err := runner.New(runner.Config{
			Store:           store,
			Client:          client,
			Creds:           mockCredsStore{},
			Clock:           clk,
			Target:          state.EndpointTarget{BaseURL: "https://configured.example.test", IDBaseURL: "https://configured.example.test"},
			HasSavedSession: false,
		})
		if err != nil {
			t.Fatalf("runner.New: %v", err)
		}

		res, runErr := r.Run(t.Context())
		if !errors.Is(runErr, runner.ErrEndpointMismatch) {
			t.Fatalf("Run error = %v, want ErrEndpointMismatch", runErr)
		}
		if res.Outcome != runner.OutcomeFailed || !res.Reauthenticated {
			t.Fatalf("Run res = %+v, want OutcomeFailed with Reauthenticated=true", res)
		}
		if client.refreshCalls != 0 {
			t.Fatalf("client.refreshCalls = %d, want 0", client.refreshCalls)
		}

		loaded, err := store.LoadRefreshRecord()
		if err != nil {
			t.Fatalf("LoadRefreshRecord: %v", err)
		}
		if loaded == nil || !reflect.DeepEqual(*loaded, otherRec) {
			t.Fatalf("loaded record = %+v, want untouched %+v", loaded, otherRec)
		}
	})

	t.Run("legacy records without target remain conservatively enforced and upgrade next day", func(t *testing.T) {
		t.Parallel()

		target := state.EndpointTarget{
			BaseURL:   "https://app.example.test",
			IDBaseURL: "https://id.example.test",
		}

		t.Run("acknowledged skips same day and upgrades next day", func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			store := state.NewStore(dir)
			clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			today := clock.TokyoDate(clk.Now())
			ackAt := clk.Now()

			if err := store.SaveRefreshRecord(state.RefreshRecord{
				TokyoDate:      today,
				Status:         state.StatusAcknowledged,
				AttemptedAt:    ackAt.Add(-time.Second),
				AcknowledgedAt: &ackAt,
				AckSummary:     "legacy-ack",
			}); err != nil {
				t.Fatalf("seed legacy acknowledged record: %v", err)
			}

			client := &mockMFClient{}
			r, err := runner.New(runner.Config{
				Store:           store,
				Client:          client,
				Creds:           mockCredsStore{},
				Clock:           clk,
				Target:          target,
				HasSavedSession: true,
			})
			if err != nil {
				t.Fatalf("runner.New: %v", err)
			}

			res1, err1 := r.Run(t.Context())
			if err1 != nil {
				t.Fatalf("same-day Run error: %v", err1)
			}
			if res1.Outcome != runner.OutcomeSkippedAlreadyAcknowledged || res1.AckSummary != "legacy-ack" {
				t.Fatalf("same-day res = %+v, want OutcomeSkippedAlreadyAcknowledged", res1)
			}
			if len(client.calls) != 0 {
				t.Fatalf("same-day client.calls = %v, want 0", client.calls)
			}

			// Next day runs refresh and upgrades record with Target.
			clk.Advance(24 * time.Hour)
			nextDay := clock.TokyoDate(clk.Now())
			res2, err2 := r.Run(t.Context())
			if err2 != nil {
				t.Fatalf("next-day Run error: %v", err2)
			}
			if res2.Outcome != runner.OutcomeAcknowledged || res2.TokyoDate != nextDay {
				t.Fatalf("next-day res = %+v, want OutcomeAcknowledged for %s", res2, nextDay)
			}
			if client.refreshCalls != 1 {
				t.Fatalf("client.refreshCalls = %d, want 1", client.refreshCalls)
			}

			upgraded, err := store.LoadRefreshRecord()
			if err != nil {
				t.Fatalf("LoadRefreshRecord after upgrade: %v", err)
			}
			if upgraded == nil || upgraded.Target == nil || *upgraded.Target != target {
				t.Fatalf("upgraded record = %+v, want Target=%+v", upgraded, target)
			}
		})

		t.Run("outcome_unknown remains blocked same day", func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			store := state.NewStore(dir)
			clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			today := clock.TokyoDate(clk.Now())

			if err := store.SaveRefreshRecord(state.RefreshRecord{
				TokyoDate:         today,
				Status:            state.StatusOutcomeUnknown,
				AttemptedAt:       clk.Now(),
				LastErrorCategory: "transport_interrupted",
			}); err != nil {
				t.Fatalf("seed legacy outcome_unknown record: %v", err)
			}

			client := &mockMFClient{}
			r, err := runner.New(runner.Config{
				Store:           store,
				Client:          client,
				Creds:           mockCredsStore{},
				Clock:           clk,
				Target:          target,
				HasSavedSession: true,
			})
			if err != nil {
				t.Fatalf("runner.New: %v", err)
			}

			res, runErr := r.Run(t.Context())
			if !errors.Is(runErr, runner.ErrOutcomeUnknown) || res.Outcome != runner.OutcomeBlockedUnknown {
				t.Fatalf("Run = (%+v, %v), want OutcomeBlockedUnknown + ErrOutcomeUnknown", res, runErr)
			}
			if len(client.calls) != 0 {
				t.Fatalf("client.calls = %v, want 0", client.calls)
			}
		})

		t.Run("in_flight promotes to outcome_unknown preserving nil target", func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			store := state.NewStore(dir)
			clk := clock.NewFixed(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
			today := clock.TokyoDate(clk.Now())

			if err := store.SaveRefreshRecord(state.RefreshRecord{
				TokyoDate:   today,
				Status:      state.StatusInFlight,
				AttemptedAt: clk.Now(),
			}); err != nil {
				t.Fatalf("seed legacy in_flight record: %v", err)
			}

			client := &mockMFClient{}
			r, err := runner.New(runner.Config{
				Store:           store,
				Client:          client,
				Creds:           mockCredsStore{},
				Clock:           clk,
				Target:          target,
				HasSavedSession: true,
			})
			if err != nil {
				t.Fatalf("runner.New: %v", err)
			}

			res, runErr := r.Run(t.Context())
			if !errors.Is(runErr, runner.ErrOutcomeUnknown) || res.Outcome != runner.OutcomeBlockedUnknown {
				t.Fatalf("Run = (%+v, %v), want OutcomeBlockedUnknown + ErrOutcomeUnknown", res, runErr)
			}
			if len(client.calls) != 0 {
				t.Fatalf("client.calls = %v, want 0", client.calls)
			}

			promoted, err := store.LoadRefreshRecord()
			if err != nil {
				t.Fatalf("LoadRefreshRecord: %v", err)
			}
			if promoted == nil || promoted.Status != state.StatusOutcomeUnknown || promoted.Target != nil {
				t.Fatalf("promoted legacy record = %+v, want StatusOutcomeUnknown with nil Target", promoted)
			}
		})
	})
}
