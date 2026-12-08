package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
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

// EndpointTarget identifies the canonical Money Forward app and ID endpoints
// a refresh record is bound to.
type EndpointTarget struct {
	BaseURL   string `json:"base_url,omitempty"`
	IDBaseURL string `json:"id_base_url,omitempty"`
}

// IsZero reports whether both BaseURL and IDBaseURL are blank.
func (t EndpointTarget) IsZero() bool {
	return strings.TrimSpace(t.BaseURL) == "" && strings.TrimSpace(t.IDBaseURL) == ""
}

// Equal reports whether t and other represent the same endpoint target.
func (t EndpointTarget) Equal(other EndpointTarget) bool {
	if t.IsZero() || other.IsZero() {
		return t.IsZero() && other.IsZero()
	}
	normA, errA := NormalizeEndpointTarget(t.BaseURL, t.IDBaseURL)
	normB, errB := NormalizeEndpointTarget(other.BaseURL, other.IDBaseURL)
	if errA == nil && errB == nil {
		return normA == normB
	}
	return strings.TrimSpace(t.BaseURL) == strings.TrimSpace(other.BaseURL) &&
		strings.TrimSpace(t.IDBaseURL) == strings.TrimSpace(other.IDBaseURL)
}

// NormalizeEndpointTarget applies mfclient endpoint defaults and canonicalizes
// scheme/hostname casing, default ports, IPv6 host formatting, and mount paths.
func NormalizeEndpointTarget(baseURL, idBaseURL string) (EndpointTarget, error) {
	baseURL = strings.TrimSpace(baseURL)
	idBaseURL = strings.TrimSpace(idBaseURL)

	if baseURL != "" && idBaseURL == "" {
		idBaseURL = baseURL
	}
	if baseURL == "" {
		baseURL = "https://moneyforward.com"
	}
	if idBaseURL == "" {
		idBaseURL = "https://id.moneyforward.com"
	}

	normBase, err := canonicalizeEndpointURL("BaseURL", baseURL)
	if err != nil {
		return EndpointTarget{}, err
	}
	normID, err := canonicalizeEndpointURL("IDBaseURL", idBaseURL)
	if err != nil {
		return EndpointTarget{}, err
	}
	return EndpointTarget{
		BaseURL:   normBase,
		IDBaseURL: normID,
	}, nil
}

func canonicalizeEndpointURL(name, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", name, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("invalid %s %q: must be http or https URL with host", name, raw)
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", fmt.Errorf("invalid %s %q: must be http or https URL with host", name, raw)
	}

	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	host := hostname
	if port != "" {
		host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}

	p := u.Path
	if p != "" {
		p = path.Clean(p)
		if p == "/" || p == "." {
			p = ""
		} else if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
	}

	canonical := url.URL{
		Scheme: scheme,
		Host:   host,
		Path:   p,
	}
	return canonical.String(), nil
}

// RefreshRecord records the state of the latest refresh attempt.
type RefreshRecord struct {
	TokyoDate         string          `json:"tokyo_date"`
	Status            RefreshStatus   `json:"status"`
	AttemptedAt       time.Time       `json:"attempted_at"`
	AcknowledgedAt    *time.Time      `json:"acknowledged_at,omitempty"`
	AckSummary        string          `json:"ack_summary,omitempty"`
	LastErrorCategory string          `json:"last_error_category,omitempty"`
	Target            *EndpointTarget `json:"target,omitempty"`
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
