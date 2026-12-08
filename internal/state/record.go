package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// RefreshStatus describes the persisted lifecycle state of a refresh attempt.
type RefreshStatus string

const (
	// StatusInFlight indicates a refresh request has started and not yet resolved.
	StatusInFlight RefreshStatus = "in_flight"
	// StatusAcknowledged indicates the refresh succeeded and was acknowledged.
	StatusAcknowledged RefreshStatus = "acknowledged"
	// StatusOutcomeUnknown indicates the refresh outcome could not be verified.
	StatusOutcomeUnknown RefreshStatus = "outcome_unknown"
)

// RefreshRecord records the state of the latest refresh attempt.
type RefreshRecord struct {
	TokyoDate         string        `json:"tokyo_date"`
	Status            RefreshStatus `json:"status"`
	AttemptedAt       time.Time     `json:"attempted_at"`
	AcknowledgedAt    *time.Time    `json:"acknowledged_at,omitempty"`
	AckSummary        string        `json:"ack_summary,omitempty"`
	LastErrorCategory string        `json:"last_error_category,omitempty"`
}

// AlertState tracks deduplication and suppression state for error alerts.
type AlertState struct {
	Active          bool      `json:"active"`
	Key             string    `json:"key,omitempty"`
	FirstAlertAt    time.Time `json:"first_alert_at,omitempty"`
	LastAlertAt     time.Time `json:"last_alert_at,omitempty"`
	SuppressedCount int       `json:"suppressed_count"`
}

// Store manages all persisted state files inside a state directory.
type Store struct {
	dir     string
	hooks   *WriteHooks
	cookies *CookieStore
}

// NewStore creates a Store backed by dir.
func NewStore(dir string) *Store {
	return NewStoreWithHooks(dir, nil)
}

// NewStoreWithHooks creates a Store backed by dir with optional write hooks.
func NewStoreWithHooks(dir string, hooks *WriteHooks) *Store {
	return &Store{
		dir:     dir,
		hooks:   hooks,
		cookies: NewCookieStoreWithHooks(dir, hooks),
	}
}

// Dir returns the root state directory path.
func (s *Store) Dir() string {
	return s.dir
}

// Cookies returns the CookieStore for this state directory.
func (s *Store) Cookies() *CookieStore {
	return s.cookies
}

// LoadRefreshRecord loads refresh-state.json, returning (nil, nil) if it does
// not exist.
func (s *Store) LoadRefreshRecord() (*RefreshRecord, error) {
	var rec RefreshRecord
	found, err := loadJSONFile(filepath.Join(s.dir, "refresh-state.json"), &rec)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &rec, nil
}

// SaveRefreshRecord atomically persists rec to refresh-state.json.
func (s *Store) SaveRefreshRecord(rec RefreshRecord) error {
	return saveJSONFile(filepath.Join(s.dir, "refresh-state.json"), rec, s.hooks)
}

// LoadAlertState loads alert-state.json, returning a zero AlertState if it does
// not exist.
func (s *Store) LoadAlertState() (AlertState, error) {
	var st AlertState
	found, err := loadJSONFile(filepath.Join(s.dir, "alert-state.json"), &st)
	if err != nil {
		return AlertState{}, err
	}
	if !found {
		return AlertState{}, nil
	}
	return st, nil
}

// SaveAlertState atomically persists st to alert-state.json.
func (s *Store) SaveAlertState(st AlertState) error {
	return saveJSONFile(filepath.Join(s.dir, "alert-state.json"), st, s.hooks)
}

func loadJSONFile(path string, dst any) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read %q: %w", path, err)
	}
	if err = json.Unmarshal(data, dst); err != nil {
		return false, fmt.Errorf("decode %q: %w", path, err)
	}
	return true, nil
}

func saveJSONFile(path string, v any, hooks *WriteHooks) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %q: %w", path, err)
	}
	data = append(data, '\n')
	return AtomicWriteFile(path, data, FileMode, hooks)
}
