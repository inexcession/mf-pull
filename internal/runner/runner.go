// Package runner orchestrates the Money Forward refresh and login-check workflows.
package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"mf-pull/internal/alert"
	"mf-pull/internal/clock"
	"mf-pull/internal/mfclient"
	"mf-pull/internal/secrets"
	"mf-pull/internal/state"
)

// ErrOutcomeUnknown indicates that a refresh attempt for the current Tokyo date
// could not be confirmed as either unsubmitted or acknowledged, so automated
// retries are blocked until an operator verifies the state.
var ErrOutcomeUnknown = errors.New("refresh outcome unknown for current Tokyo date")

// ErrEndpointMismatch indicates that persisted refresh state is bound to a
// different Money Forward app or ID endpoint target than the runner configuration.
var ErrEndpointMismatch = errors.New("refresh state belongs to a different endpoint target")

// MFClient defines the Money Forward client operations required by Runner.
type MFClient interface {
	CheckSession(ctx context.Context) error
	SignIn(ctx context.Context, creds secrets.Store) error
	RequestBulkRefresh(ctx context.Context) (mfclient.RefreshAck, error)
	ExportCookies() []state.StoredCookie
}

// Outcome describes the high-level result of a Runner.Run execution.
type Outcome string

const (
	// OutcomeAcknowledged indicates the bulk refresh succeeded and was acknowledged.
	OutcomeAcknowledged Outcome = "acknowledged"
	// OutcomeSkippedAlreadyAcknowledged indicates a refresh was already acknowledged for the current Tokyo date.
	OutcomeSkippedAlreadyAcknowledged Outcome = "skipped_already_acknowledged"
	// OutcomeSkippedLocked indicates another process currently holds the state directory lock.
	OutcomeSkippedLocked Outcome = "skipped_locked"
	// OutcomeBlockedUnknown indicates the run was blocked because the current Tokyo date has an unknown refresh outcome.
	OutcomeBlockedUnknown Outcome = "blocked_unknown"
	// OutcomeFailed indicates the run failed before a refresh was acknowledged.
	OutcomeFailed Outcome = "failed"
)

// Result summarizes the outcome of a single Runner.Run invocation.
type Result struct {
	TokyoDate       string
	Outcome         Outcome
	Reauthenticated bool
	AckSummary      string
}

// AlertStateAdapter adapts *state.Store to the alert.StateStore interface.
type AlertStateAdapter struct {
	Store *state.Store
}

var _ alert.StateStore = (*AlertStateAdapter)(nil)

// LoadAlertState loads alert deduplication state from the underlying store.
func (a *AlertStateAdapter) LoadAlertState() (alert.State, error) {
	if a == nil || a.Store == nil {
		return alert.State{}, errors.New("alert state adapter: store is nil")
	}
	st, err := a.Store.LoadAlertState()
	if err != nil {
		return alert.State{}, fmt.Errorf("load alert state: %w", err)
	}
	return alert.State{
		Active:          st.Active,
		Key:             st.Key,
		FirstAlertAt:    st.FirstAlertAt,
		LastAlertAt:     st.LastAlertAt,
		SuppressedCount: st.SuppressedCount,
	}, nil
}

// SaveAlertState persists alert deduplication state to the underlying store.
func (a *AlertStateAdapter) SaveAlertState(st alert.State) error {
	if a == nil || a.Store == nil {
		return errors.New("alert state adapter: store is nil")
	}
	if err := a.Store.SaveAlertState(state.AlertState{
		Active:          st.Active,
		Key:             st.Key,
		FirstAlertAt:    st.FirstAlertAt,
		LastAlertAt:     st.LastAlertAt,
		SuppressedCount: st.SuppressedCount,
	}); err != nil {
		return fmt.Errorf("save alert state: %w", err)
	}
	return nil
}

const defaultAlertDeliveryTimeout = 10 * time.Second

// Config configures a Runner instance.
type Config struct {
	Store           *state.Store
	Client          MFClient
	ClientFactory   func(initialCookies []state.StoredCookie) (MFClient, error)
	Creds           secrets.Store
	Clock           clock.Clock
	Notifier        *alert.DedupNotifier
	Logger          *slog.Logger
	Target          state.EndpointTarget
	HasSavedSession bool
	AlertTimeout    time.Duration
}

// Runner coordinates locking, idempotent daily state transitions, session
// authentication, refresh submission, cookie persistence, and alerting.
type Runner struct {
	store           *state.Store
	client          MFClient
	clientFactory   func(initialCookies []state.StoredCookie) (MFClient, error)
	creds           secrets.Store
	clock           clock.Clock
	notifier        *alert.DedupNotifier
	logger          *slog.Logger
	target          *state.EndpointTarget
	hasSavedSession bool
	alertTimeout    time.Duration
}

// New validates cfg, applies defaults for optional fields, and constructs a Runner.
func New(cfg Config) (*Runner, error) {
	if cfg.Store == nil {
		return nil, errors.New("runner config: store is required")
	}
	if cfg.Client == nil && cfg.ClientFactory == nil {
		return nil, errors.New("runner config: client or client factory is required")
	}
	if cfg.Creds == nil {
		return nil, errors.New("runner config: creds store is required")
	}
	if cfg.Clock == nil {
		cfg.Clock = clock.SystemClock{}
	}
	if cfg.Notifier == nil {
		cfg.Notifier = alert.NewDedupNotifier(
			alert.NopNotifier{},
			&AlertStateAdapter{Store: cfg.Store},
			nil,
			cfg.Clock.Now,
		)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	alertTimeout := cfg.AlertTimeout
	if alertTimeout <= 0 {
		alertTimeout = defaultAlertDeliveryTimeout
	}
	var target *state.EndpointTarget
	if !cfg.Target.IsZero() {
		normalized, err := state.NormalizeEndpointTarget(cfg.Target.BaseURL, cfg.Target.IDBaseURL)
		if err != nil {
			return nil, fmt.Errorf("runner config: target: %w", err)
		}
		target = &normalized
	}

	return &Runner{
		store:           cfg.Store,
		client:          cfg.Client,
		clientFactory:   cfg.ClientFactory,
		creds:           cfg.Creds,
		clock:           cfg.Clock,
		notifier:        cfg.Notifier,
		logger:          cfg.Logger,
		target:          target,
		hasSavedSession: cfg.HasSavedSession,
		alertTimeout:    alertTimeout,
	}, nil
}

// Run executes one idempotent refresh attempt for the current Tokyo calendar date.
func (r *Runner) Run(ctx context.Context) (Result, error) {
	today := clock.TokyoDate(r.clock.Now())

	lock, err := state.TryAcquireLock(r.store.Dir())
	if err != nil {
		if errors.Is(err, state.ErrLocked) {
			r.logger.InfoContext(ctx, "refresh skipped because state directory is locked", slog.String("tokyo_date", today))
			return Result{TokyoDate: today, Outcome: OutcomeSkippedLocked}, nil
		}
		return Result{TokyoDate: today, Outcome: OutcomeFailed}, fmt.Errorf("acquire lock: %w", err)
	}
	defer func() {
		if relErr := lock.Release(); relErr != nil {
			r.logger.WarnContext(ctx, "release lock failed", slog.Any("error", relErr))
		}
	}()

	prevRec, err := r.store.LoadRefreshRecord()
	if err != nil {
		return Result{TokyoDate: today, Outcome: OutcomeFailed}, fmt.Errorf("load refresh record: %w", err)
	}

	if mismatchErr := r.checkEndpointTarget(prevRec); mismatchErr != nil {
		return Result{TokyoDate: today, Outcome: OutcomeFailed}, mismatchErr
	}

	if res, handled, checkErr := r.checkDailyRecord(ctx, today, prevRec); handled {
		return res, checkErr
	}

	client := r.client
	hasSavedSession := r.hasSavedSession
	if r.clientFactory != nil {
		cookies, loadErr := r.store.Cookies().Load()
		if loadErr != nil {
			return Result{TokyoDate: today, Outcome: OutcomeFailed}, fmt.Errorf("load cookies: %w", loadErr)
		}
		builtClient, buildErr := r.clientFactory(cookies)
		if buildErr != nil {
			return Result{TokyoDate: today, Outcome: OutcomeFailed}, fmt.Errorf("create client: %w", buildErr)
		}
		client = builtClient
		hasSavedSession = len(cookies) > 0
	}

	reauthed, err := r.ensureAuthenticated(ctx, client, hasSavedSession)
	if err != nil {
		return Result{TokyoDate: today, Outcome: OutcomeFailed, Reauthenticated: reauthed}, err
	}

	attempt, res, handled, err := r.prepareRefreshAttempt(ctx, reauthed)
	if handled {
		return res, err
	}

	ack, err := client.RequestBulkRefresh(ctx)
	if errors.Is(err, mfclient.ErrSessionExpired) && !reauthed {
		if restoreErr := r.restoreRefreshRecord(ctx, attempt.prevRec); restoreErr != nil {
			r.sendAlert(ctx, stateSaveAlert("Could not restore refresh state after an expired session response."))
			return Result{TokyoDate: attempt.date, Outcome: OutcomeFailed}, restoreErr
		}
		if signInErr := r.signInAndSaveCookies(ctx, client); signInErr != nil {
			return Result{TokyoDate: attempt.date, Outcome: OutcomeFailed}, signInErr
		}
		reauthed = true
		attempt, res, handled, err = r.prepareRefreshAttempt(ctx, reauthed)
		if handled {
			return res, err
		}
		ack, err = client.RequestBulkRefresh(ctx)
	}

	if err == nil {
		ackAt := r.clock.Now()
		if saveErr := r.store.SaveRefreshRecord(state.RefreshRecord{
			TokyoDate:      attempt.date,
			Status:         state.StatusAcknowledged,
			AttemptedAt:    attempt.attemptedAt,
			AcknowledgedAt: &ackAt,
			AckSummary:     ack.Status,
			Target:         cloneTarget(r.target),
		}); saveErr != nil {
			r.sendAlert(ctx, stateSaveAlert("Refresh was acknowledged by Money Forward, but persisting the acknowledged record failed."))
			return Result{
				TokyoDate:       attempt.date,
				Outcome:         OutcomeFailed,
				Reauthenticated: reauthed,
				AckSummary:      ack.Status,
			}, fmt.Errorf("save acknowledged refresh record: %w", saveErr)
		}

		if cookieErr := r.saveCookies(ctx, client); cookieErr != nil {
			return Result{
				TokyoDate:       attempt.date,
				Outcome:         OutcomeFailed,
				Reauthenticated: reauthed,
				AckSummary:      ack.Status,
			}, cookieErr
		}

		if resetErr := r.notifier.Reset(ctx); resetErr != nil {
			r.logger.WarnContext(ctx, "reset alert state failed", slog.Any("error", resetErr))
		}

		return Result{
			TokyoDate:       attempt.date,
			Outcome:         OutcomeAcknowledged,
			Reauthenticated: reauthed,
			AckSummary:      ack.Status,
		}, nil
	}

	if errors.Is(err, mfclient.ErrSessionExpired) {
		if restoreErr := r.restoreRefreshRecord(ctx, attempt.prevRec); restoreErr != nil {
			r.sendAlert(ctx, classifyAuthAlert(err))
			return Result{TokyoDate: attempt.date, Outcome: OutcomeFailed, Reauthenticated: reauthed}, errors.Join(fmt.Errorf("request bulk refresh: %w", err), restoreErr)
		}
		r.sendAlert(ctx, classifyAuthAlert(err))
		return Result{TokyoDate: attempt.date, Outcome: OutcomeFailed, Reauthenticated: reauthed}, fmt.Errorf("request bulk refresh: %w", err)
	}

	if errors.Is(err, mfclient.ErrInteractiveChallenge) {
		if restoreErr := r.restoreRefreshRecord(ctx, attempt.prevRec); restoreErr != nil {
			r.sendAlert(ctx, classifyAuthAlert(err))
			return Result{TokyoDate: attempt.date, Outcome: OutcomeFailed, Reauthenticated: reauthed}, errors.Join(fmt.Errorf("request bulk refresh: %w", err), restoreErr)
		}
		r.sendAlert(ctx, classifyAuthAlert(err))
		return Result{TokyoDate: attempt.date, Outcome: OutcomeFailed, Reauthenticated: reauthed}, fmt.Errorf("request bulk refresh: %w", err)
	}

	category, detail := classifyRefreshUnknownError(attempt.date, err)
	if saveErr := r.store.SaveRefreshRecord(state.RefreshRecord{
		TokyoDate:         attempt.date,
		Status:            state.StatusOutcomeUnknown,
		AttemptedAt:       attempt.attemptedAt,
		LastErrorCategory: category,
		Target:            cloneTarget(r.target),
	}); saveErr != nil {
		r.logger.WarnContext(ctx, "save outcome_unknown refresh record failed", slog.Any("error", saveErr))
	}
	r.sendAlert(ctx, outcomeUnknownAlert(attempt.date, detail))
	return Result{
		TokyoDate:       attempt.date,
		Outcome:         OutcomeBlockedUnknown,
		Reauthenticated: reauthed,
	}, fmt.Errorf("%w: %w", ErrOutcomeUnknown, err)
}

type preparedAttempt struct {
	date        string
	attemptedAt time.Time
	prevRec     *state.RefreshRecord
}

func cloneTarget(t *state.EndpointTarget) *state.EndpointTarget {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}

func (r *Runner) checkEndpointTarget(rec *state.RefreshRecord) error {
	if rec == nil || r.target == nil || rec.Target == nil || rec.Target.IsZero() {
		return nil
	}
	recNorm, err := state.NormalizeEndpointTarget(rec.Target.BaseURL, rec.Target.IDBaseURL)
	if err != nil || !recNorm.Equal(*r.target) {
		return fmt.Errorf(
			"%w: state bound to app=%q id=%q, configured app=%q id=%q",
			ErrEndpointMismatch,
			rec.Target.BaseURL,
			rec.Target.IDBaseURL,
			r.target.BaseURL,
			r.target.IDBaseURL,
		)
	}
	return nil
}

func (r *Runner) checkDailyRecord(ctx context.Context, date string, rec *state.RefreshRecord) (Result, bool, error) {
	if rec == nil || rec.TokyoDate != date {
		return Result{}, false, nil
	}

	switch rec.Status {
	case state.StatusAcknowledged:
		r.logger.InfoContext(
			ctx,
			"refresh already acknowledged for current Tokyo date",
			slog.String("tokyo_date", date),
			slog.String("ack_summary", rec.AckSummary),
		)
		return Result{
			TokyoDate:  date,
			Outcome:    OutcomeSkippedAlreadyAcknowledged,
			AckSummary: rec.AckSummary,
		}, true, nil
	case state.StatusInFlight:
		updated := *rec
		updated.Status = state.StatusOutcomeUnknown
		updated.LastErrorCategory = "process_interrupted"
		updated.Target = cloneTarget(rec.Target)
		if saveErr := r.store.SaveRefreshRecord(updated); saveErr != nil {
			return Result{TokyoDate: date, Outcome: OutcomeFailed}, true, fmt.Errorf("promote in-flight record to outcome_unknown: %w", saveErr)
		}
		r.sendAlert(ctx, outcomeUnknownAlert(
			date,
			fmt.Sprintf("A previous refresh attempt started for %s but was interrupted before Money Forward acknowledged it.", date),
		))
		return Result{TokyoDate: date, Outcome: OutcomeBlockedUnknown}, true, ErrOutcomeUnknown
	case state.StatusOutcomeUnknown:
		r.sendAlert(ctx, outcomeUnknownAlert(
			date,
			fmt.Sprintf("A previous refresh attempt for %s ended with an unknown outcome and remains blocked.", date),
		))
		return Result{TokyoDate: date, Outcome: OutcomeBlockedUnknown}, true, ErrOutcomeUnknown
	default:
		return Result{TokyoDate: date, Outcome: OutcomeFailed}, true, fmt.Errorf("unexpected refresh status %q for %s", rec.Status, date)
	}
}

const maxDateRolloverRetries = 4

func (r *Runner) prepareRefreshAttempt(ctx context.Context, reauthed bool) (preparedAttempt, Result, bool, error) {
	for range maxDateRolloverRetries {
		attemptedAt := r.clock.Now()
		attemptDate := clock.TokyoDate(attemptedAt)

		curRec, err := r.store.LoadRefreshRecord()
		if err != nil {
			return preparedAttempt{}, Result{
				TokyoDate:       attemptDate,
				Outcome:         OutcomeFailed,
				Reauthenticated: reauthed,
			}, true, fmt.Errorf("load refresh record: %w", err)
		}

		if mismatchErr := r.checkEndpointTarget(curRec); mismatchErr != nil {
			return preparedAttempt{}, Result{
				TokyoDate:       attemptDate,
				Outcome:         OutcomeFailed,
				Reauthenticated: reauthed,
			}, true, mismatchErr
		}

		if res, handled, checkErr := r.checkDailyRecord(ctx, attemptDate, curRec); handled {
			res.Reauthenticated = reauthed
			return preparedAttempt{}, res, true, checkErr
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			return preparedAttempt{}, Result{
				TokyoDate:       attemptDate,
				Outcome:         OutcomeFailed,
				Reauthenticated: reauthed,
			}, true, ctxErr
		}

		if saveErr := r.store.SaveRefreshRecord(state.RefreshRecord{
			TokyoDate:   attemptDate,
			Status:      state.StatusInFlight,
			AttemptedAt: attemptedAt,
			Target:      cloneTarget(r.target),
		}); saveErr != nil {
			r.sendAlert(ctx, stateSaveAlert("Could not persist in-flight refresh state before submitting refresh."))
			return preparedAttempt{}, Result{
				TokyoDate:       attemptDate,
				Outcome:         OutcomeFailed,
				Reauthenticated: reauthed,
			}, true, fmt.Errorf("save in-flight refresh record: %w", saveErr)
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			restoreErr := r.restoreRefreshRecord(ctx, curRec)
			return preparedAttempt{}, Result{
				TokyoDate:       clock.TokyoDate(r.clock.Now()),
				Outcome:         OutcomeFailed,
				Reauthenticated: reauthed,
			}, true, errors.Join(ctxErr, restoreErr)
		}

		postWriteDate := clock.TokyoDate(r.clock.Now())
		if postWriteDate != attemptDate {
			if restoreErr := r.restoreRefreshRecord(ctx, curRec); restoreErr != nil {
				r.sendAlert(ctx, stateSaveAlert("Could not restore refresh state after Tokyo date rollover."))
				return preparedAttempt{}, Result{
					TokyoDate:       postWriteDate,
					Outcome:         OutcomeFailed,
					Reauthenticated: reauthed,
				}, true, fmt.Errorf("restore refresh record after date rollover: %w", restoreErr)
			}
			continue
		}

		return preparedAttempt{
			date:        attemptDate,
			attemptedAt: attemptedAt,
			prevRec:     curRec,
		}, Result{}, false, nil
	}

	finalDate := clock.TokyoDate(r.clock.Now())
	return preparedAttempt{}, Result{
		TokyoDate:       finalDate,
		Outcome:         OutcomeFailed,
		Reauthenticated: reauthed,
	}, true, fmt.Errorf("prepare refresh attempt: Tokyo date rolled over %d consecutive times", maxDateRolloverRetries)
}

// CheckLogin verifies credentials by performing a full sign-in without
// submitting a bulk refresh, persisting rotated cookies and resetting alert
// deduplication state on success.
func (r *Runner) CheckLogin(ctx context.Context) error {
	lock, err := state.TryAcquireLock(r.store.Dir())
	if err != nil {
		if errors.Is(err, state.ErrLocked) {
			return state.ErrLocked
		}
		return fmt.Errorf("acquire lock: %w", err)
	}
	defer func() {
		if relErr := lock.Release(); relErr != nil {
			r.logger.WarnContext(ctx, "release lock failed", slog.Any("error", relErr))
		}
	}()

	client := r.client
	if r.clientFactory != nil {
		builtClient, buildErr := r.clientFactory(nil)
		if buildErr != nil {
			return fmt.Errorf("create client: %w", buildErr)
		}
		client = builtClient
	} else if resetter, ok := r.client.(interface {
		ResetCookies([]state.StoredCookie) error
	}); ok {
		if resetErr := resetter.ResetCookies(nil); resetErr != nil {
			return fmt.Errorf("reset client cookies: %w", resetErr)
		}
	}

	if signInErr := r.signInAndSaveCookies(ctx, client); signInErr != nil {
		return signInErr
	}

	if resetErr := r.notifier.Reset(ctx); resetErr != nil {
		r.logger.WarnContext(ctx, "reset alert state failed", slog.Any("error", resetErr))
	}
	return nil
}

func (r *Runner) ensureAuthenticated(ctx context.Context, client MFClient, hasSavedSession bool) (bool, error) {
	if !hasSavedSession {
		if err := r.signInAndSaveCookies(ctx, client); err != nil {
			return false, err
		}
		return true, nil
	}

	err := client.CheckSession(ctx)
	if err == nil {
		return false, nil
	}
	if errors.Is(err, mfclient.ErrSessionExpired) {
		if signInErr := r.signInAndSaveCookies(ctx, client); signInErr != nil {
			return false, signInErr
		}
		return true, nil
	}

	r.sendAlert(ctx, classifyAuthAlert(err))
	return false, fmt.Errorf("check session: %w", err)
}

func (r *Runner) signInAndSaveCookies(ctx context.Context, client MFClient) error {
	if err := client.SignIn(ctx, r.creds); err != nil {
		r.sendAlert(ctx, classifyAuthAlert(err))
		return fmt.Errorf("sign in: %w", err)
	}
	return r.saveCookies(ctx, client)
}

func (r *Runner) saveCookies(ctx context.Context, client MFClient) error {
	if err := r.store.Cookies().Save(client.ExportCookies()); err != nil {
		r.sendAlert(ctx, stateSaveAlert("Authentication succeeded, but persisting session cookies failed."))
		return fmt.Errorf("save cookies: %w", err)
	}
	return nil
}

func (r *Runner) restoreRefreshRecord(ctx context.Context, prevRec *state.RefreshRecord) error {
	if prevRec != nil {
		if err := r.store.SaveRefreshRecord(*prevRec); err != nil {
			r.logger.WarnContext(ctx, "restore prior refresh record failed", slog.Any("error", err))
			return fmt.Errorf("restore prior refresh record: %w", err)
		}
		return nil
	}
	recordPath := filepath.Join(r.store.Dir(), "refresh-state.json")
	if err := os.Remove(recordPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		r.logger.WarnContext(ctx, "remove uncommitted in-flight refresh record failed", slog.Any("error", err))
		return fmt.Errorf("remove uncommitted in-flight refresh record: %w", err)
	}
	return nil
}

func (r *Runner) sendAlert(ctx context.Context, a alert.Alert) {
	if a.OccurredAt.IsZero() {
		a.OccurredAt = r.clock.Now()
	}
	alertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.alertTimeout)
	defer cancel()
	sent, err := r.notifier.Send(alertCtx, a)
	if err != nil {
		if sent {
			r.logger.WarnContext(
				alertCtx,
				"alert delivered, but alert state persistence failed",
				slog.String("key", a.Key),
				slog.Any("error", err),
			)
			return
		}
		r.logger.WarnContext(alertCtx, "send alert failed", slog.String("key", a.Key), slog.Any("error", err))
	}
}

func classifyAuthAlert(err error) alert.Alert {
	switch {
	case errors.Is(err, mfclient.ErrInvalidCredentials):
		return alert.Alert{
			Key:      "auth_invalid_credentials",
			Severity: "error",
			Title:    "Money Forward credentials rejected",
			Message:  "Money Forward rejected the configured email or password.",
			Action:   "Verify the stored email and password secrets, then run check-login to confirm authentication.",
		}
	case errors.Is(err, mfclient.ErrInvalidTOTP):
		return alert.Alert{
			Key:      "auth_invalid_totp",
			Severity: "error",
			Title:    "Money Forward TOTP code rejected",
			Message:  "Money Forward rejected the generated two-factor authentication code.",
			Action:   "Verify system clock synchronization and the stored TOTP seed, then run check-login.",
		}
	case errors.Is(err, mfclient.ErrInteractiveChallenge):
		return alert.Alert{
			Key:      "auth_interactive_challenge",
			Severity: "error",
			Title:    "Money Forward interactive challenge required",
			Message:  "Money Forward requested an interactive verification challenge that cannot be automated.",
			Action:   "Sign in manually to Money Forward in a browser to clear the challenge, then retry.",
		}
	default:
		return alert.Alert{
			Key:      "auth_failed",
			Severity: "error",
			Title:    "Money Forward authentication failed",
			Message:  "Authentication with Money Forward failed before submitting a refresh.",
			Action:   "Check network connectivity, credentials, and logs, then run check-login.",
		}
	}
}

func classifyRefreshUnknownError(today string, err error) (category, detail string) {
	switch {
	case errors.Is(err, mfclient.ErrTransportInterrupted):
		return "transport_interrupted", fmt.Sprintf(
			"The bulk refresh request for %s was interrupted before Money Forward returned a response.",
			today,
		)
	case errors.Is(err, mfclient.ErrUnacknowledgedRefresh):
		return "unacknowledged_refresh", fmt.Sprintf(
			"Money Forward responded to the bulk refresh request for %s without an explicit acknowledgement.",
			today,
		)
	default:
		return "unexpected_refresh_error", fmt.Sprintf(
			"The bulk refresh request for %s failed with an ambiguous error after submission.",
			today,
		)
	}
}

func outcomeUnknownAlert(today, detail string) alert.Alert {
	return alert.Alert{
		Key:      "outcome_unknown:" + today,
		Severity: "error",
		Title:    "Evening refresh outcome unknown",
		Message:  detail,
		Action:   fmt.Sprintf("Check Money Forward manually to verify whether accounts refreshed for %s before clearing state or retrying.", today),
	}
}

func stateSaveAlert(detail string) alert.Alert {
	return alert.Alert{
		Key:      "state_save_failed",
		Severity: "error",
		Title:    "Failed to persist Money Forward state",
		Message:  detail,
		Action:   "Check state directory permissions and available disk space before retrying.",
	}
}
