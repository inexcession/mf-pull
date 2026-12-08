package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// ErrInsecureFilePermissions is returned when a persisted state file has group
// or world permissions instead of owner-only (0600).
var ErrInsecureFilePermissions = errors.New("state file permissions must be owner-only (0600)")

// StoredCookie represents a serialized HTTP cookie stored on disk.
type StoredCookie struct {
	Name     string        `json:"name"`
	Value    string        `json:"value"`
	Path     string        `json:"path,omitempty"`
	Domain   string        `json:"domain,omitempty"`
	HostOnly bool          `json:"host_only,omitempty"`
	Expires  time.Time     `json:"expires,omitempty"`
	Secure   bool          `json:"secure,omitempty"`
	HttpOnly bool          `json:"http_only,omitempty"` //nolint:revive // Matches net/http.Cookie and required API contract.
	SameSite http.SameSite `json:"same_site,omitempty"`
}

// CookieStore persists session cookies in cookies.json inside a state
// directory.
type CookieStore struct {
	dir   string
	hooks *WriteHooks
}

// NewCookieStore creates a CookieStore backed by dir.
func NewCookieStore(dir string) *CookieStore {
	return &CookieStore{dir: dir}
}

// NewCookieStoreWithHooks creates a CookieStore backed by dir with write hooks.
func NewCookieStoreWithHooks(dir string, hooks *WriteHooks) *CookieStore {
	return &CookieStore{dir: dir, hooks: hooks}
}

// Path returns the full path to cookies.json.
func (s *CookieStore) Path() string {
	return filepath.Join(s.dir, "cookies.json")
}

// Load reads cookies from disk, returning (nil, nil) when cookies.json does not
// exist and ErrInsecureFilePermissions if permissions are broader than 0600.
func (s *CookieStore) Load() ([]StoredCookie, error) {
	path := s.Path()
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat cookies file %q: %w", path, err)
	}

	if (info.Mode().Perm() & 0o077) != 0 {
		return nil, ErrInsecureFilePermissions
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read cookies file %q: %w", path, err)
	}

	var cookies []StoredCookie
	if err = json.Unmarshal(data, &cookies); err != nil {
		return nil, fmt.Errorf("decode cookies file %q: %w", path, err)
	}
	return cookies, nil
}

// Save atomically writes cookies to cookies.json with owner-only permissions.
func (s *CookieStore) Save(cookies []StoredCookie) error {
	if cookies == nil {
		cookies = []StoredCookie{}
	}
	return saveJSONFile(s.Path(), cookies, s.hooks)
}
