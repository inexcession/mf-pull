package state

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEnsureDir(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	dir := filepath.Join(base, "nested", "state")

	if err := EnsureDir(dir); err != nil {
		t.Fatalf("EnsureDir(%q) unexpected error: %v", dir, err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("os.Stat(%q): %v", dir, err)
	}
	if !info.IsDir() {
		t.Fatalf("%q is not a directory", dir)
	}
	if perm := info.Mode().Perm(); perm != DirMode {
		t.Fatalf("dir perm = %04o, want %04o", perm, DirMode)
	}

	// Broaden permissions and verify EnsureDir tightens them back to 0700.
	if chmodErr := os.Chmod(dir, 0o755); chmodErr != nil {
		t.Fatalf("os.Chmod: %v", chmodErr)
	}
	if err = EnsureDir(dir); err != nil {
		t.Fatalf("EnsureDir tighten permissions: %v", err)
	}
	info, err = os.Stat(dir)
	if err != nil {
		t.Fatalf("os.Stat after tighten: %v", err)
	}
	if perm := info.Mode().Perm(); perm != DirMode {
		t.Fatalf("tightened dir perm = %04o, want %04o", perm, DirMode)
	}

	// Non-directory path should be rejected.
	filePath := filepath.Join(base, "not-a-dir")
	if writeErr := os.WriteFile(filePath, []byte("x"), FileMode); writeErr != nil {
		t.Fatalf("os.WriteFile: %v", writeErr)
	}
	if err = EnsureDir(filePath); err == nil {
		t.Fatalf("EnsureDir(%q) expected error for regular file", filePath)
	}
}

func TestAtomicWriteFileNormalAndInterrupted(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "state")
	store := NewCookieStore(dir)
	target := store.Path()

	initial := []StoredCookie{
		{
			Name:     "session_id",
			Value:    "initial-value",
			Path:     "/",
			Domain:   "moneyforward.com",
			Expires:  time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		},
	}

	if err := store.Save(initial); err != nil {
		t.Fatalf("initial Save: %v", err)
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target: %v", err)
	}
	if perm := info.Mode().Perm(); perm != FileMode {
		t.Fatalf("initial file perm = %04o, want %04o", perm, FileMode)
	}

	originalBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read initial target: %v", err)
	}

	sentinelErr := errors.New("simulated crash before rename")
	var hookTmpPath string
	failingStore := NewCookieStoreWithHooks(dir, &WriteHooks{
		BeforeRename: func(tmpPath, targetPath string) error {
			hookTmpPath = tmpPath
			if targetPath != target {
				t.Fatalf("BeforeRename targetPath = %q, want %q", targetPath, target)
			}
			tmpInfo, statErr := os.Stat(tmpPath)
			if statErr != nil {
				t.Fatalf("stat temp file in hook: %v", statErr)
			}
			if perm := tmpInfo.Mode().Perm(); perm != FileMode {
				t.Fatalf("temp file perm = %04o, want %04o", perm, FileMode)
			}
			return sentinelErr
		},
	})

	err = failingStore.Save([]StoredCookie{{Name: "session_id", Value: "corrupted-new"}})
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("failing Save error = %v, want errors.Is(_, %v)", err, sentinelErr)
	}
	if hookTmpPath == "" {
		t.Fatal("BeforeRename hook was not called")
	}

	// Original cookies.json must remain intact with old content and 0600 permissions.
	afterBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target after failed save: %v", err)
	}
	if string(afterBytes) != string(originalBytes) {
		t.Fatalf("target content changed after failed atomic write:\ngot:  %s\nwant: %s", afterBytes, originalBytes)
	}
	info, err = os.Stat(target)
	if err != nil {
		t.Fatalf("stat target after failed save: %v", err)
	}
	if perm := info.Mode().Perm(); perm != FileMode {
		t.Fatalf("file perm after failed save = %04o, want %04o", perm, FileMode)
	}

	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load after failed save: %v", err)
	}
	if !reflect.DeepEqual(loaded, initial) {
		t.Fatalf("loaded cookies = %+v, want %+v", loaded, initial)
	}

	// Verify no .tmp-* file remains in dir.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("leftover temp file found: %s", entry.Name())
		}
	}
}

func TestCookieStoreLoadMissingEmptyAndInsecurePermissions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store := NewCookieStore(dir)

	// Missing file returns (nil, nil).
	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("Load missing file error = %v, want nil", err)
	}
	if loaded != nil {
		t.Fatalf("Load missing file = %+v, want nil", loaded)
	}

	// Saving nil slice marshals as [] rather than null.
	if err = store.Save(nil); err != nil {
		t.Fatalf("Save(nil): %v", err)
	}
	raw, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", store.Path(), err)
	}
	if strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("Save(nil) wrote %q, want \"[]\"", strings.TrimSpace(string(raw)))
	}

	// Reject 0644 permissions with ErrInsecureFilePermissions.
	if err = os.Chmod(store.Path(), 0o644); err != nil {
		t.Fatalf("Chmod(0644): %v", err)
	}
	_, err = store.Load()
	if !errors.Is(err, ErrInsecureFilePermissions) {
		t.Fatalf("Load(0644) error = %v, want ErrInsecureFilePermissions", err)
	}
}

func TestCookieStoreHostOnlyAndLegacyJSON(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store := NewCookieStore(dir)

	want := []StoredCookie{
		{
			Name:     "host_sid",
			Value:    "v1",
			Path:     "/sign_in",
			Domain:   "app.example.test",
			HostOnly: true,
			Expires:  time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC),
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		},
		{
			Name:     "domain_sid",
			Value:    "v2",
			Path:     "/",
			Domain:   "example.test",
			HostOnly: false,
		},
	}

	if err := store.Save(want); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load roundtrip: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Load roundtrip = %+v, want %+v", got, want)
	}

	// Legacy JSON without host_only field should load with HostOnly: false.
	legacyJSON := `[
  {
    "name": "legacy_session",
    "value": "legacy-val",
    "path": "/",
    "domain": "moneyforward.com",
    "secure": true,
    "http_only": true
  }
]`
	if err = os.WriteFile(store.Path(), []byte(legacyJSON), FileMode); err != nil {
		t.Fatalf("WriteFile legacy JSON: %v", err)
	}
	gotLegacy, err := store.Load()
	if err != nil {
		t.Fatalf("Load legacy JSON: %v", err)
	}
	wantLegacy := []StoredCookie{
		{
			Name:     "legacy_session",
			Value:    "legacy-val",
			Path:     "/",
			Domain:   "moneyforward.com",
			HostOnly: false,
			Secure:   true,
			HttpOnly: true,
		},
	}
	if !reflect.DeepEqual(gotLegacy, wantLegacy) {
		t.Fatalf("Load legacy JSON = %+v, want %+v", gotLegacy, wantLegacy)
	}
}

func TestTryAcquireLockOverlapAndConcurrency(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "lockstate")

	lock1, err := TryAcquireLock(dir)
	if err != nil {
		t.Fatalf("TryAcquireLock(1): %v", err)
	}

	lock2, err := TryAcquireLock(dir)
	if !errors.Is(err, ErrLocked) {
		if lock2 != nil {
			_ = lock2.Release()
		}
		_ = lock1.Release()
		t.Fatalf("TryAcquireLock(2) error = %v, want ErrLocked", err)
	}

	if err = lock1.Release(); err != nil {
		t.Fatalf("lock1.Release(): %v", err)
	}
	// Releasing again and releasing nil should be safe no-ops.
	if err = lock1.Release(); err != nil {
		t.Fatalf("second lock1.Release(): %v", err)
	}
	var nilLock *FileLock
	if err = nilLock.Release(); err != nil {
		t.Fatalf("nilLock.Release(): %v", err)
	}

	lock2, err = TryAcquireLock(dir)
	if err != nil {
		t.Fatalf("TryAcquireLock(after release): %v", err)
	}
	if err = lock2.Release(); err != nil {
		t.Fatalf("lock2.Release(): %v", err)
	}

	// Concurrent goroutines racing to acquire the lock.
	const workers = 12
	var acquiredCount atomic.Int32
	var lockedCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			l, acqErr := TryAcquireLock(dir)
			if acqErr == nil {
				acquiredCount.Add(1)
				time.Sleep(25 * time.Millisecond)
				if relErr := l.Release(); relErr != nil {
					t.Errorf("concurrent Release(): %v", relErr)
				}
				return
			}
			if errors.Is(acqErr, ErrLocked) {
				lockedCount.Add(1)
				return
			}
			t.Errorf("unexpected concurrent TryAcquireLock error: %v", acqErr)
		}()
	}

	close(start)
	wg.Wait()

	if acquiredCount.Load() < 1 {
		t.Fatalf("acquiredCount = %d, want >= 1", acquiredCount.Load())
	}
	if acquiredCount.Load()+lockedCount.Load() != workers {
		t.Fatalf("acquired (%d) + locked (%d) != %d", acquiredCount.Load(), lockedCount.Load(), workers)
	}

	// Lock must be acquirable once all goroutines have finished.
	finalLock, err := TryAcquireLock(dir)
	if err != nil {
		t.Fatalf("final TryAcquireLock: %v", err)
	}
	if err = finalLock.Release(); err != nil {
		t.Fatalf("finalLock.Release(): %v", err)
	}
}

func TestRefreshRecordAndAlertStateRoundtrips(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "records")
	store := NewStore(dir)

	if store.Dir() != dir {
		t.Fatalf("store.Dir() = %q, want %q", store.Dir(), dir)
	}
	if store.Cookies().Path() != filepath.Join(dir, "cookies.json") {
		t.Fatalf("store.Cookies().Path() = %q", store.Cookies().Path())
	}

	// Missing files return nil / zero values without error.
	missingRec, err := store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord missing: %v", err)
	}
	if missingRec != nil {
		t.Fatalf("LoadRefreshRecord missing = %+v, want nil", missingRec)
	}

	missingAlert, err := store.LoadAlertState()
	if err != nil {
		t.Fatalf("LoadAlertState missing: %v", err)
	}
	if missingAlert != (AlertState{}) {
		t.Fatalf("LoadAlertState missing = %+v, want zero value", missingAlert)
	}

	// RefreshRecord roundtrip across statuses.
	attemptedAt := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ackAt := attemptedAt.Add(3 * time.Second)
	wantRec := RefreshRecord{
		TokyoDate:         "2026-12-08",
		Status:            StatusAcknowledged,
		AttemptedAt:       attemptedAt,
		AcknowledgedAt:    &ackAt,
		AckSummary:        "refreshed 3 accounts",
		LastErrorCategory: "",
	}
	if err = store.SaveRefreshRecord(wantRec); err != nil {
		t.Fatalf("SaveRefreshRecord: %v", err)
	}
	gotRec, err := store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord: %v", err)
	}
	if gotRec == nil || !reflect.DeepEqual(*gotRec, wantRec) {
		t.Fatalf("LoadRefreshRecord = %+v, want %+v", gotRec, wantRec)
	}

	inFlightRec := RefreshRecord{
		TokyoDate:         "2026-12-09",
		Status:            StatusOutcomeUnknown,
		AttemptedAt:       attemptedAt.Add(24 * time.Hour),
		LastErrorCategory: "network_timeout",
	}
	if err = store.SaveRefreshRecord(inFlightRec); err != nil {
		t.Fatalf("SaveRefreshRecord(outcome_unknown): %v", err)
	}
	gotRec, err = store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord(outcome_unknown): %v", err)
	}
	if gotRec == nil || !reflect.DeepEqual(*gotRec, inFlightRec) {
		t.Fatalf("LoadRefreshRecord = %+v, want %+v", gotRec, inFlightRec)
	}

	// AlertState roundtrip.
	firstAlert := time.Date(2026, 12, 8, 9, 30, 0, 0, time.UTC)
	lastAlert := firstAlert.Add(2 * time.Hour)
	wantAlert := AlertState{
		Active:          true,
		Key:             "auth_expired",
		FirstAlertAt:    firstAlert,
		LastAlertAt:     lastAlert,
		SuppressedCount: 4,
	}
	if err = store.SaveAlertState(wantAlert); err != nil {
		t.Fatalf("SaveAlertState: %v", err)
	}
	gotAlert, err := store.LoadAlertState()
	if err != nil {
		t.Fatalf("LoadAlertState: %v", err)
	}
	if !reflect.DeepEqual(gotAlert, wantAlert) {
		t.Fatalf("LoadAlertState = %+v, want %+v", gotAlert, wantAlert)
	}
}

type fakeDirSyncer struct {
	syncErr  error
	closeErr error
	synced   bool
	closed   bool
}

func (f *fakeDirSyncer) Sync() error {
	f.synced = true
	return f.syncErr
}

func (f *fakeDirSyncer) Close() error {
	f.closed = true
	return f.closeErr
}

func TestSyncDirWithOpenerSurfacesErrors(t *testing.T) {
	t.Parallel()

	openErr := errors.New("open dir failed")
	err := syncDirWithOpener("/tmp/nonexistent", func(string) (dirSyncer, error) {
		return nil, openErr
	})
	if !errors.Is(err, openErr) {
		t.Fatalf("syncDirWithOpener open error = %v, want errors.Is(_, %v)", err, openErr)
	}

	syncErr := errors.New("sync dir failed")
	closeErr := errors.New("close dir failed")
	fake := &fakeDirSyncer{syncErr: syncErr, closeErr: closeErr}
	err = syncDirWithOpener("/tmp/some-dir", func(string) (dirSyncer, error) {
		return fake, nil
	})
	if !fake.synced {
		t.Fatal("expected Sync() to be called")
	}
	if !fake.closed {
		t.Fatal("expected Close() to be called even when Sync() fails")
	}
	if !errors.Is(err, syncErr) {
		t.Fatalf("syncDirWithOpener sync error = %v, want errors.Is(_, %v)", err, syncErr)
	}
	if !errors.Is(err, closeErr) {
		t.Fatalf("syncDirWithOpener close error = %v, want errors.Is(_, %v)", err, closeErr)
	}
}

func TestSaveRefreshRecordSyncDirFailure(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "state")
	sentinelErr := errors.New("simulated parent dir sync failure")
	var hookedDir string

	failingStore := NewStoreWithHooks(dir, &WriteHooks{
		SyncDir: func(d string) error {
			hookedDir = d
			return sentinelErr
		},
	})

	rec := RefreshRecord{
		TokyoDate:   "2026-12-08",
		Status:      StatusInFlight,
		AttemptedAt: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
	}
	err := failingStore.SaveRefreshRecord(rec)
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("SaveRefreshRecord error = %v, want errors.Is(_, %v)", err, sentinelErr)
	}
	if hookedDir != dir {
		t.Fatalf("SyncDir hook dir = %q, want %q", hookedDir, dir)
	}

	target := filepath.Join(dir, "refresh-state.json")
	info, statErr := os.Stat(target)
	if statErr != nil {
		t.Fatalf("os.Stat(%q): %v", target, statErr)
	}
	if perm := info.Mode().Perm(); perm != FileMode {
		t.Fatalf("target file perm = %04o, want %04o", perm, FileMode)
	}

	entries, readDirErr := os.ReadDir(dir)
	if readDirErr != nil {
		t.Fatalf("os.ReadDir(%q): %v", dir, readDirErr)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("leftover temp file found: %s", entry.Name())
		}
	}

	loaded, loadErr := NewStore(dir).LoadRefreshRecord()
	if loadErr != nil {
		t.Fatalf("LoadRefreshRecord after SyncDir failure: %v", loadErr)
	}
	if loaded == nil || !reflect.DeepEqual(*loaded, rec) {
		t.Fatalf("LoadRefreshRecord = %+v, want %+v", loaded, rec)
	}
}

func TestNormalizeEndpointTargetAndEqual(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		baseURL   string
		idBaseURL string
		want      EndpointTarget
		wantErr   bool
	}{
		{
			name:      "both empty uses production defaults",
			baseURL:   "",
			idBaseURL: "",
			want: EndpointTarget{
				BaseURL:   "https://moneyforward.com",
				IDBaseURL: "https://id.moneyforward.com",
			},
		},
		{
			name:      "custom base with empty id defaults id to base",
			baseURL:   "https://127.0.0.1:8443/app/",
			idBaseURL: "",
			want: EndpointTarget{
				BaseURL:   "https://127.0.0.1:8443/app",
				IDBaseURL: "https://127.0.0.1:8443/app",
			},
		},
		{
			name:      "empty base with custom id uses default base",
			baseURL:   "",
			idBaseURL: "HTTPS://ID.EXAMPLE.TEST:443/",
			want: EndpointTarget{
				BaseURL:   "https://moneyforward.com",
				IDBaseURL: "https://id.example.test",
			},
		},
		{
			name:      "case default ports and trailing slash normalized",
			baseURL:   "  HTTPS://MoneyForward.COM:443/  ",
			idBaseURL: "HTTP://ID.MoneyForward.COM:80///",
			want: EndpointTarget{
				BaseURL:   "https://moneyforward.com",
				IDBaseURL: "http://id.moneyforward.com",
			},
		},
		{
			name:      "mount prefix preserved and trailing slashes trimmed",
			baseURL:   "https://Proxy.Example.Test:443/app-a///",
			idBaseURL: "https://Proxy.Example.Test:8443/id-a/",
			want: EndpointTarget{
				BaseURL:   "https://proxy.example.test/app-a",
				IDBaseURL: "https://proxy.example.test:8443/id-a",
			},
		},
		{
			name:      "ipv6 default and custom ports",
			baseURL:   "https://[::1]:443/mf/",
			idBaseURL: "http://[::1]:8080/id/",
			want: EndpointTarget{
				BaseURL:   "https://[::1]/mf",
				IDBaseURL: "http://[::1]:8080/id",
			},
		},
		{
			name:      "invalid scheme rejected",
			baseURL:   "ftp://example.com",
			idBaseURL: "https://id.example.com",
			wantErr:   true,
		},
		{
			name:      "missing host rejected",
			baseURL:   "https:///app",
			idBaseURL: "https://id.example.com",
			wantErr:   true,
		},
		{
			name:      "invalid id base rejected",
			baseURL:   "https://app.example.com",
			idBaseURL: "not-a-url",
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := NormalizeEndpointTarget(tc.baseURL, tc.idBaseURL)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NormalizeEndpointTarget(%q, %q) = %+v, want error", tc.baseURL, tc.idBaseURL, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeEndpointTarget(%q, %q) unexpected error: %v", tc.baseURL, tc.idBaseURL, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeEndpointTarget(%q, %q) = %+v, want %+v", tc.baseURL, tc.idBaseURL, got, tc.want)
			}
		})
	}

	var zero EndpointTarget
	if !zero.IsZero() {
		t.Fatal("zero EndpointTarget.IsZero() = false, want true")
	}
	if !(EndpointTarget{BaseURL: "  ", IDBaseURL: "\t"}).IsZero() {
		t.Fatal("whitespace EndpointTarget.IsZero() = false, want true")
	}
	if !zero.Equal(EndpointTarget{}) {
		t.Fatal("zero targets should be Equal")
	}

	tA := EndpointTarget{BaseURL: "HTTPS://APP.EXAMPLE.TEST:443/app-a/", IDBaseURL: "https://id.example.test:443/"}
	tASame := EndpointTarget{BaseURL: "https://app.example.test/app-a", IDBaseURL: "https://id.example.test"}
	tBDiffPrefix := EndpointTarget{BaseURL: "https://app.example.test/app-b", IDBaseURL: "https://id.example.test"}
	tCDiffID := EndpointTarget{BaseURL: "https://app.example.test/app-a", IDBaseURL: "https://id-other.example.test"}

	if tA.IsZero() {
		t.Fatal("populated EndpointTarget.IsZero() = true, want false")
	}
	if !tA.Equal(tASame) {
		t.Fatalf("expected %+v to Equal %+v", tA, tASame)
	}
	if tA.Equal(tBDiffPrefix) {
		t.Fatalf("expected %+v NOT to Equal %+v", tA, tBDiffPrefix)
	}
	if tA.Equal(tCDiffID) {
		t.Fatalf("expected %+v NOT to Equal %+v", tA, tCDiffID)
	}
	if tA.Equal(zero) || zero.Equal(tA) {
		t.Fatalf("expected non-zero target NOT to Equal zero target")
	}
}

func TestRefreshRecordTargetJSONRoundtrip(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store := NewStore(dir)
	attemptedAt := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ackAt := attemptedAt.Add(2 * time.Second)

	withTarget := RefreshRecord{
		TokyoDate:      "2026-12-08",
		Status:         StatusAcknowledged,
		AttemptedAt:    attemptedAt,
		AcknowledgedAt: &ackAt,
		AckSummary:     "queued",
		Target: &EndpointTarget{
			BaseURL:   "https://app.example.test/mount",
			IDBaseURL: "https://id.example.test",
		},
	}
	if err := store.SaveRefreshRecord(withTarget); err != nil {
		t.Fatalf("SaveRefreshRecord(withTarget): %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "refresh-state.json"))
	if err != nil {
		t.Fatalf("ReadFile refresh-state.json: %v", err)
	}
	if !strings.Contains(string(raw), `"target"`) || !strings.Contains(string(raw), `"base_url"`) || !strings.Contains(string(raw), `"id_base_url"`) {
		t.Fatalf("expected target fields in JSON, got:\n%s", raw)
	}

	loaded, err := store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord(withTarget): %v", err)
	}
	if loaded == nil || !reflect.DeepEqual(*loaded, withTarget) {
		t.Fatalf("loaded = %+v, want %+v", loaded, withTarget)
	}

	withoutTarget := RefreshRecord{
		TokyoDate:   "2026-12-08",
		Status:      StatusInFlight,
		AttemptedAt: attemptedAt,
	}
	if err = store.SaveRefreshRecord(withoutTarget); err != nil {
		t.Fatalf("SaveRefreshRecord(withoutTarget): %v", err)
	}
	raw, err = os.ReadFile(filepath.Join(dir, "refresh-state.json"))
	if err != nil {
		t.Fatalf("ReadFile refresh-state.json without target: %v", err)
	}
	if strings.Contains(string(raw), `"target"`) {
		t.Fatalf("expected target to be omitted when nil, got:\n%s", raw)
	}
	loaded, err = store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord(withoutTarget): %v", err)
	}
	if loaded == nil || loaded.Target != nil || !reflect.DeepEqual(*loaded, withoutTarget) {
		t.Fatalf("loaded without target = %+v, want %+v", loaded, withoutTarget)
	}

	// Legacy JSON without target field decodes cleanly with Target == nil.
	legacyJSON := `{
  "tokyo_date": "2026-12-08",
  "status": "acknowledged",
  "attempted_at": "2026-12-08T12:00:00Z",
  "ack_summary": "legacy-ok"
}
`
	if err = os.WriteFile(filepath.Join(dir, "refresh-state.json"), []byte(legacyJSON), FileMode); err != nil {
		t.Fatalf("WriteFile legacy JSON: %v", err)
	}
	loadedLegacy, err := store.LoadRefreshRecord()
	if err != nil {
		t.Fatalf("LoadRefreshRecord(legacy): %v", err)
	}
	if loadedLegacy == nil || loadedLegacy.Target != nil || loadedLegacy.Status != StatusAcknowledged || loadedLegacy.AckSummary != "legacy-ok" {
		t.Fatalf("loadedLegacy = %+v, want legacy acknowledged record with nil Target", loadedLegacy)
	}
}
