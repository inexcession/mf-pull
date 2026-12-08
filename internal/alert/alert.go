// Package alert provides deduplicated alert delivery and concrete notifiers.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	defaultWebhookTimeout = 10 * time.Second
	maxDrainBytes         = 64 * 1024
)

var (
	// ErrEmptyWebhookURL is returned when WebhookNotifier is configured with an empty URL.
	ErrEmptyWebhookURL = errors.New("webhook URL is empty")
	// ErrWebhookStatus is returned when a webhook endpoint responds with a non-2xx HTTP status.
	ErrWebhookStatus = errors.New("webhook returned non-2xx status")
)

// Scrubber redacts sensitive values from alert strings before persistence or delivery.
type Scrubber interface {
	Scrub(string) string
}

// State tracks the active deduplication window for an alert key.
type State struct {
	Active          bool
	Key             string
	FirstAlertAt    time.Time
	LastAlertAt     time.Time
	SuppressedCount int
}

// StateStore persists and loads alert deduplication state.
type StateStore interface {
	LoadAlertState() (State, error)
	SaveAlertState(State) error
}

// Alert represents a single operational notification payload.
type Alert struct {
	Key        string    `json:"key"`
	Severity   string    `json:"severity"`
	Title      string    `json:"title"`
	Message    string    `json:"message"`
	Action     string    `json:"action"`
	OccurredAt time.Time `json:"occurred_at"`
}

// Notifier delivers an Alert to an underlying destination.
type Notifier interface {
	Notify(ctx context.Context, a Alert) error
}

// DedupNotifier suppresses repeated alerts with the same key while an alert state is active.
type DedupNotifier struct {
	inner    Notifier
	store    StateStore
	scrubber Scrubber
	now      func() time.Time
}

// NewDedupNotifier creates a DedupNotifier wrapping inner with optional state persistence,
// secret scrubbing, and clock injection.
func NewDedupNotifier(inner Notifier, store StateStore, scrubber Scrubber, now func() time.Time) *DedupNotifier {
	if now == nil {
		now = time.Now
	}
	return &DedupNotifier{
		inner:    inner,
		store:    store,
		scrubber: scrubber,
		now:      now,
	}
}

func (d *DedupNotifier) currentTime() time.Time {
	if d.now != nil {
		return d.now()
	}
	return time.Now()
}

// Send scrubs and timestamps a, suppresses duplicates for the currently active key,
// and delivers new or changed alerts via the inner Notifier.
func (d *DedupNotifier) Send(ctx context.Context, a Alert) (sent bool, err error) {
	if d.scrubber != nil {
		a.Key = d.scrubber.Scrub(a.Key)
		a.Severity = d.scrubber.Scrub(a.Severity)
		a.Title = d.scrubber.Scrub(a.Title)
		a.Message = d.scrubber.Scrub(a.Message)
		a.Action = d.scrubber.Scrub(a.Action)
	}
	if a.OccurredAt.IsZero() {
		a.OccurredAt = d.currentTime()
	}

	var (
		st      State
		loadErr error
	)
	if d.store != nil {
		loaded, lErr := d.store.LoadAlertState()
		if lErr != nil {
			loadErr = fmt.Errorf("load alert state: %w", lErr)
		} else {
			st = loaded
		}
	}

	if loadErr == nil && st.Active && st.Key == a.Key {
		st.SuppressedCount++
		st.LastAlertAt = a.OccurredAt
		if d.store != nil {
			if saveErr := d.store.SaveAlertState(st); saveErr != nil {
				return false, fmt.Errorf("save alert state: %w", saveErr)
			}
		}
		return false, nil
	}

	if d.inner != nil {
		if notifyErr := d.inner.Notify(ctx, a); notifyErr != nil {
			return false, errors.Join(loadErr, fmt.Errorf("notify alert: %w", notifyErr))
		}
	}

	if d.store != nil {
		next := State{
			Active:          true,
			Key:             a.Key,
			FirstAlertAt:    a.OccurredAt,
			LastAlertAt:     a.OccurredAt,
			SuppressedCount: 0,
		}
		if saveErr := d.store.SaveAlertState(next); saveErr != nil {
			return true, errors.Join(loadErr, fmt.Errorf("save alert state: %w", saveErr))
		}
	}

	return true, loadErr
}

// Reset clears the active alert state so future alerts with the previous key are delivered again.
func (d *DedupNotifier) Reset(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("reset alert state: %w", err)
	}
	if d.store == nil {
		return nil
	}
	st, err := d.store.LoadAlertState()
	if err != nil {
		return fmt.Errorf("load alert state: %w", err)
	}
	if !st.Active {
		return nil
	}
	if err = d.store.SaveAlertState(State{}); err != nil {
		return fmt.Errorf("save alert state: %w", err)
	}
	return nil
}

// NopNotifier discards all alerts and always succeeds.
type NopNotifier struct{}

// Notify implements Notifier by doing nothing and returning nil.
func (NopNotifier) Notify(context.Context, Alert) error {
	return nil
}

// LogNotifier emits alerts as structured log entries via slog.Logger.
type LogNotifier struct {
	Logger *slog.Logger
}

// NewLogNotifier creates a LogNotifier using logger, defaulting to slog.Default() if nil.
func NewLogNotifier(logger *slog.Logger) *LogNotifier {
	if logger == nil {
		logger = slog.Default()
	}
	return &LogNotifier{Logger: logger}
}

// Notify logs the alert fields at error level using the configured slog.Logger.
func (l *LogNotifier) Notify(ctx context.Context, a Alert) error {
	logger := l.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger.ErrorContext(
		ctx,
		"alert",
		slog.String("key", a.Key),
		slog.String("severity", a.Severity),
		slog.String("title", a.Title),
		slog.String("message", a.Message),
		slog.String("action", a.Action),
		slog.Time("occurred_at", a.OccurredAt),
	)
	return nil
}

// WebhookNotifier delivers alerts as JSON payloads over HTTP POST.
type WebhookNotifier struct {
	url    string
	client *http.Client
}

// NewWebhookNotifier creates a WebhookNotifier targeting webhookURL with an optional HTTP client.
// When client is nil, an *http.Client with a 10-second timeout is used.
func NewWebhookNotifier(webhookURL string, client *http.Client) *WebhookNotifier {
	if client == nil {
		client = &http.Client{Timeout: defaultWebhookTimeout}
	}
	return &WebhookNotifier{
		url:    webhookURL,
		client: client,
	}
}

// Notify marshals a as JSON and POSTs it to the configured webhook URL.
func (w *WebhookNotifier) Notify(ctx context.Context, a Alert) error {
	if w.url == "" {
		return ErrEmptyWebhookURL
	}
	body, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("marshal alert: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return sanitizeWebhookError("create webhook request", w.url, err)
	}
	req.Header.Set("Content-Type", "application/json")

	client := w.client
	if client == nil {
		client = &http.Client{Timeout: defaultWebhookTimeout}
	}

	resp, err := client.Do(req)
	if err != nil {
		return sanitizeWebhookError("send webhook request", w.url, err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("%w: %d", ErrWebhookStatus, resp.StatusCode)
	}
	return nil
}

const redactedWebhookURL = "[redacted-webhook-url]"

type sanitizedWebhookError struct {
	msg string
	err error
}

func (e *sanitizedWebhookError) Error() string {
	return e.msg
}

func (e *sanitizedWebhookError) Unwrap() error {
	return e.err
}

func sanitizeWebhookTarget(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return redactedWebhookURL
	}
	return u.Scheme + "://" + u.Host
}

func sanitizeWebhookError(action, rawURL string, err error) error {
	if err == nil {
		return nil
	}
	target := sanitizeWebhookTarget(rawURL)

	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		inner := urlErr.Err
		safeInnerMsg := scrubWebhookURLs(inner.Error(), target, rawURL, urlErr.URL)
		return &sanitizedWebhookError{
			msg: fmt.Sprintf("%s (%s): %s", action, target, safeInnerMsg),
			err: inner,
		}
	}

	safeMsg := scrubWebhookURLs(err.Error(), target, rawURL)
	return &sanitizedWebhookError{
		msg: fmt.Sprintf("%s (%s): %s", action, target, safeMsg),
		err: err,
	}
}

func scrubWebhookURLs(msg, target string, candidates ...string) string {
	var unique []string
	for _, c := range candidates {
		if c == "" || slices.Contains(unique, c) {
			continue
		}
		unique = append(unique, c)
	}
	slices.SortFunc(unique, func(a, b string) int {
		if len(a) != len(b) {
			if len(a) > len(b) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	for _, c := range unique {
		msg = strings.ReplaceAll(msg, c, target)
	}
	return msg
}
