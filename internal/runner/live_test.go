package runner

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joho/godotenv"

	"mf-pull/internal/alert"
	"mf-pull/internal/clock"
	"mf-pull/internal/mfclient"
	"mf-pull/internal/redact"
	"mf-pull/internal/secrets"
	"mf-pull/internal/state"
)

func resolveLiveStateDir(t *testing.T) string {
	t.Helper()

	if stateDir := strings.TrimSpace(os.Getenv("MF_STATE_DIR")); stateDir != "" {
		return stateDir
	}
	return t.TempDir()
}

func newLiveRunner(t *testing.T, stateDir string) (*Runner, *state.Store) {
	t.Helper()

	return newLiveRunnerWithClient(t, stateDir, mfclient.DefaultEndpoints(), nil, clock.SystemClock{})
}

func newLiveRunnerWithClient(
	t *testing.T,
	stateDir string,
	endpoints mfclient.Endpoints,
	httpClient *http.Client,
	clk clock.Clock,
) (*Runner, *state.Store) {
	t.Helper()

	if clk == nil {
		clk = clock.SystemClock{}
	}

	store := state.NewStore(stateDir)

	var creds secrets.Store
	if secretsDir := strings.TrimSpace(os.Getenv("MF_SECRETS_DIR")); secretsDir != "" {
		creds = secrets.NewFileStore(secretsDir)
	} else {
		creds = secrets.NewEnvStore("MF_")
	}

	scrubber := redact.NewScrubber()
	logger := slog.New(redact.NewSlogHandler(slog.NewTextHandler(os.Stderr, nil), scrubber))

	notifier := alert.NewDedupNotifier(
		alert.NewLogNotifier(logger),
		&AlertStateAdapter{Store: store},
		scrubber,
		clk.Now,
	)

	r, err := New(Config{
		Store: store,
		ClientFactory: func(initialCookies []state.StoredCookie) (MFClient, error) {
			return mfclient.New(mfclient.Config{
				Endpoints:      endpoints,
				HTTPClient:     httpClient,
				Clock:          clk,
				Scrubber:       scrubber,
				Logger:         logger,
				InitialCookies: initialCookies,
			})
		},
		Creds:    creds,
		Clock:    clk,
		Notifier: notifier,
		Logger:   logger,
		Target: state.EndpointTarget{
			BaseURL:   endpoints.BaseURL,
			IDBaseURL: endpoints.IDBaseURL,
		},
	})
	if err != nil {
		t.Fatalf("runner.New: %v", err)
	}

	return r, store
}

func liveSignInEnabled() bool {
	return os.Getenv("MF_LIVE_TEST") == "1"
}

func liveRefreshEnabled() bool {
	return os.Getenv("MF_LIVE_TEST") == "1" && os.Getenv("MF_LIVE_REFRESH") == "1"
}

func loadLiveDotenv(t *testing.T, paths ...string) {
	t.Helper()
	loadLiveDotenvWithWarn(t, t.Logf, paths...)
}

func loadLiveDotenvWithWarn(t *testing.T, warn func(format string, args ...any), paths ...string) {
	t.Helper()

	for _, path := range paths {
		info, statErr := os.Stat(path)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}
		if !isLiveEnvModeSecure(info.Mode()) && warn != nil {
			warn("WARNING: env file %q has permissions %s (broader than 0600); recommend chmod 600", path, formatLiveEnvMode(info.Mode()))
		}

		values, err := godotenv.Read(path)
		if err != nil {
			continue
		}
		envDir := filepath.Dir(path)
		if absPath, absErr := filepath.Abs(path); absErr == nil {
			envDir = filepath.Dir(absPath)
		}
		for k, v := range values {
			if k == "MF_LIVE_TEST" || k == "MF_LIVE_REFRESH" {
				continue
			}
			if _, exists := os.LookupEnv(k); exists {
				continue
			}
			if (k == "MF_STATE_DIR" || k == "MF_SECRETS_DIR") && v != "" && !filepath.IsAbs(v) {
				v = filepath.Clean(filepath.Join(envDir, v))
			}
			t.Setenv(k, v)
		}
	}
}

func isLiveEnvModeSecure(mode os.FileMode) bool {
	return (mode.Perm()&^0o600) == 0 &&
		(mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)) == 0
}

func formatLiveEnvMode(mode os.FileMode) string {
	unixMode := uint32(mode.Perm())
	if (mode & os.ModeSetuid) != 0 {
		unixMode |= 0o4000
	}
	if (mode & os.ModeSetgid) != 0 {
		unixMode |= 0o2000
	}
	if (mode & os.ModeSticky) != 0 {
		unixMode |= 0o1000
	}
	return fmt.Sprintf("%04o", unixMode)
}

func TestLiveSignInFeasibility(t *testing.T) {
	if !liveSignInEnabled() {
		t.Skip("set MF_LIVE_TEST=1 to run live Money Forward sign-in check")
	}
	loadLiveDotenv(t, "../../.env", ".env")

	r, store := newLiveRunner(t, resolveLiveStateDir(t))
	if err := r.CheckLogin(t.Context()); err != nil {
		t.Fatalf("CheckLogin failed: %v", err)
	}

	cookies, err := store.Cookies().Load()
	if err != nil {
		t.Fatalf("load persisted cookies: %v", err)
	}
	t.Logf("live CheckLogin succeeded: cookies_saved=%d", len(cookies))
}

func runLiveBulkRefreshAndDuplicateSkip(
	t *testing.T,
	endpoints mfclient.Endpoints,
	httpClient *http.Client,
	clk clock.Clock,
) (Result, Result, string) {
	t.Helper()

	stateDir := resolveLiveStateDir(t)

	r1, _ := newLiveRunnerWithClient(t, stateDir, endpoints, httpClient, clk)
	res1, err := r1.Run(t.Context())
	if err != nil {
		t.Fatalf("first live Run failed: %v", err)
	}
	if res1.Outcome != OutcomeAcknowledged {
		t.Fatalf("first live Run Outcome = %q, want %q", res1.Outcome, OutcomeAcknowledged)
	}

	r2, _ := newLiveRunnerWithClient(t, stateDir, endpoints, httpClient, clk)
	res2, err := r2.Run(t.Context())
	if err != nil {
		t.Fatalf("second live Run failed: %v", err)
	}
	if res2.Outcome != OutcomeSkippedAlreadyAcknowledged {
		t.Fatalf("second live Run Outcome = %q, want %q", res2.Outcome, OutcomeSkippedAlreadyAcknowledged)
	}

	return res1, res2, stateDir
}

func TestLiveBulkRefreshAndDuplicateSkip(t *testing.T) {
	if !liveRefreshEnabled() {
		t.Skip("set MF_LIVE_TEST=1 MF_LIVE_REFRESH=1 to run live bulk refresh check")
	}
	loadLiveDotenv(t, "../../.env", ".env")

	res1, res2, _ := runLiveBulkRefreshAndDuplicateSkip(t, mfclient.DefaultEndpoints(), nil, clock.SystemClock{})
	t.Logf(
		"live Run 1 succeeded: tokyo_date=%s outcome=%s reauthenticated=%t ack_summary=%q",
		res1.TokyoDate,
		res1.Outcome,
		res1.Reauthenticated,
		res1.AckSummary,
	)
	t.Logf(
		"live Run 2 skipped duplicate: tokyo_date=%s outcome=%s",
		res2.TokyoDate,
		res2.Outcome,
	)
}

func unsetLiveTestEnv(t *testing.T, keys ...string) {
	t.Helper()

	for _, k := range keys {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("unset %s: %v", k, err)
		}
	}
}

func assertLiveTestSkipped(t *testing.T, name string, fn func(*testing.T)) {
	t.Helper()

	var skipped bool
	t.Run(name, func(subT *testing.T) {
		defer func() {
			skipped = subT.Skipped()
		}()
		fn(subT)
	})
	if !skipped {
		t.Fatalf("%s did not skip", name)
	}
}

func TestLiveOptInGateOffline(t *testing.T) {
	t.Run("dotenv flags alone leave both live tests skipped", func(subT *testing.T) {
		unsetLiveTestEnv(subT, "MF_LIVE_TEST", "MF_LIVE_REFRESH", "MF_EMAIL", "MF_PASSWORD", "MF_TOTP_SEED")
		dir := subT.TempDir()
		subT.Chdir(dir)

		envContent := strings.Join([]string{
			"MF_LIVE_TEST=1",
			"MF_LIVE_REFRESH=1",
			"MF_EMAIL=dotenv@example.com",
			"MF_PASSWORD=dotenv-password",
			"MF_TOTP_SEED=JBSWY3DPEHPK3PXP",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envContent), 0o600); err != nil {
			subT.Fatalf("write .env: %v", err)
		}

		if liveSignInEnabled() {
			subT.Fatal("liveSignInEnabled() = true, want false")
		}
		if liveRefreshEnabled() {
			subT.Fatal("liveRefreshEnabled() = true, want false")
		}

		assertLiveTestSkipped(subT, "TestLiveSignInFeasibility", TestLiveSignInFeasibility)
		assertLiveTestSkipped(subT, "TestLiveBulkRefreshAndDuplicateSkip", TestLiveBulkRefreshAndDuplicateSkip)
	})

	t.Run("sign-in opt-in loads dotenv creds without enabling refresh", func(subT *testing.T) {
		unsetLiveTestEnv(subT, "MF_LIVE_REFRESH", "MF_EMAIL", "MF_PASSWORD", "MF_TOTP_SEED")
		subT.Setenv("MF_LIVE_TEST", "1")
		dir := subT.TempDir()
		subT.Chdir(dir)

		envContent := strings.Join([]string{
			"MF_LIVE_REFRESH=1",
			"MF_EMAIL=dotenv@example.com",
			"MF_PASSWORD=dotenv-password",
			"MF_TOTP_SEED=JBSWY3DPEHPK3PXP",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envContent), 0o600); err != nil {
			subT.Fatalf("write .env: %v", err)
		}

		if !liveSignInEnabled() {
			subT.Fatal("liveSignInEnabled() = false, want true")
		}

		loadLiveDotenv(subT, ".env")

		if got := os.Getenv("MF_EMAIL"); got != "dotenv@example.com" {
			subT.Fatalf("MF_EMAIL = %q, want %q", got, "dotenv@example.com")
		}
		if got := os.Getenv("MF_PASSWORD"); got != "dotenv-password" {
			subT.Fatalf("MF_PASSWORD = %q, want %q", got, "dotenv-password")
		}
		if got := os.Getenv("MF_TOTP_SEED"); got != "JBSWY3DPEHPK3PXP" {
			subT.Fatalf("MF_TOTP_SEED = %q, want %q", got, "JBSWY3DPEHPK3PXP")
		}
		if _, exists := os.LookupEnv("MF_LIVE_REFRESH"); exists {
			subT.Fatal("MF_LIVE_REFRESH was loaded from .env, want unset")
		}
		if liveRefreshEnabled() {
			subT.Fatal("liveRefreshEnabled() = true, want false")
		}

		assertLiveTestSkipped(subT, "TestLiveBulkRefreshAndDuplicateSkip", TestLiveBulkRefreshAndDuplicateSkip)
	})

	t.Run("invoking env credentials take precedence over dotenv", func(subT *testing.T) {
		unsetLiveTestEnv(subT, "MF_LIVE_TEST", "MF_LIVE_REFRESH", "MF_PASSWORD", "MF_TOTP_SEED")
		subT.Setenv("MF_EMAIL", "shell@example.com")
		dir := subT.TempDir()
		subT.Chdir(dir)

		envContent := strings.Join([]string{
			"MF_EMAIL=dotenv@example.com",
			"MF_PASSWORD=dotenv-password",
			"MF_TOTP_SEED=JBSWY3DPEHPK3PXP",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envContent), 0o600); err != nil {
			subT.Fatalf("write .env: %v", err)
		}

		loadLiveDotenv(subT, ".env")

		if got := os.Getenv("MF_EMAIL"); got != "shell@example.com" {
			subT.Fatalf("MF_EMAIL = %q, want %q", got, "shell@example.com")
		}
		if got := os.Getenv("MF_PASSWORD"); got != "dotenv-password" {
			subT.Fatalf("MF_PASSWORD = %q, want %q", got, "dotenv-password")
		}
		if got := os.Getenv("MF_TOTP_SEED"); got != "JBSWY3DPEHPK3PXP" {
			subT.Fatalf("MF_TOTP_SEED = %q, want %q", got, "JBSWY3DPEHPK3PXP")
		}
	})

	t.Run("relative MF_STATE_DIR and MF_SECRETS_DIR resolve against dotenv directory", func(subT *testing.T) {
		unsetLiveTestEnv(subT, "MF_STATE_DIR", "MF_SECRETS_DIR")
		rootDir := subT.TempDir()
		pkgDir := filepath.Join(rootDir, "internal", "runner")
		if mkErr := os.MkdirAll(pkgDir, 0o755); mkErr != nil {
			subT.Fatalf("MkdirAll: %v", mkErr)
		}
		subT.Chdir(pkgDir)

		absSecrets := filepath.Join(subT.TempDir(), "abs-secrets")
		envContent := strings.Join([]string{
			"MF_STATE_DIR=./state",
			"MF_SECRETS_DIR=" + absSecrets,
		}, "\n") + "\n"
		if writeErr := os.WriteFile(filepath.Join(rootDir, ".env"), []byte(envContent), 0o600); writeErr != nil {
			subT.Fatalf("write .env: %v", writeErr)
		}

		loadLiveDotenv(subT, "../../.env")

		wantState := filepath.Join(rootDir, "state")
		if got := os.Getenv("MF_STATE_DIR"); got != wantState {
			subT.Fatalf("MF_STATE_DIR = %q, want %q", got, wantState)
		}
		if got := os.Getenv("MF_SECRETS_DIR"); got != absSecrets {
			subT.Fatalf("MF_SECRETS_DIR = %q, want %q", got, absSecrets)
		}
	})

	t.Run("dotenv permissions 0600 or stricter emit no warning", func(subT *testing.T) {
		for _, mode := range []os.FileMode{0o600, 0o400} {
			subT.Run(fmt.Sprintf("%04o", mode), func(caseT *testing.T) {
				unsetLiveTestEnv(caseT, "MF_EMAIL")
				dir := caseT.TempDir()
				envPath := filepath.Join(dir, ".env")
				if writeErr := os.WriteFile(envPath, []byte("MF_EMAIL=secure@example.com\n"), 0o600); writeErr != nil {
					caseT.Fatalf("write .env: %v", writeErr)
				}
				if chmodErr := os.Chmod(envPath, mode); chmodErr != nil {
					caseT.Fatalf("chmod .env: %v", chmodErr)
				}

				var warnings []string
				loadLiveDotenvWithWarn(caseT, func(format string, args ...any) {
					warnings = append(warnings, fmt.Sprintf(format, args...))
				}, envPath)

				if len(warnings) != 0 {
					caseT.Fatalf("unexpected warnings for mode %04o: %v", mode, warnings)
				}
				if got := os.Getenv("MF_EMAIL"); got != "secure@example.com" {
					caseT.Fatalf("MF_EMAIL = %q, want %q", got, "secure@example.com")
				}
			})
		}
	})

	t.Run("dotenv permissions broader than 0600 warn but still load", func(subT *testing.T) {
		for _, mode := range []os.FileMode{0o644, 0o700} {
			subT.Run(fmt.Sprintf("%04o", mode), func(caseT *testing.T) {
				unsetLiveTestEnv(caseT, "MF_EMAIL")
				dir := caseT.TempDir()
				envPath := filepath.Join(dir, ".env")
				if writeErr := os.WriteFile(envPath, []byte("MF_EMAIL=warn@example.com\n"), 0o600); writeErr != nil {
					caseT.Fatalf("write .env: %v", writeErr)
				}
				if chmodErr := os.Chmod(envPath, mode); chmodErr != nil {
					caseT.Fatalf("chmod .env: %v", chmodErr)
				}

				var warnings []string
				loadLiveDotenvWithWarn(caseT, func(format string, args ...any) {
					warnings = append(warnings, fmt.Sprintf(format, args...))
				}, envPath)

				if len(warnings) != 1 {
					caseT.Fatalf("warning count = %d, want 1; warnings=%v", len(warnings), warnings)
				}
				wantMode := fmt.Sprintf("%04o", mode)
				if !strings.Contains(warnings[0], "recommend chmod 600") || !strings.Contains(warnings[0], wantMode) {
					caseT.Fatalf("warning = %q, want chmod 600 recommendation and mode %s", warnings[0], wantMode)
				}
				if got := os.Getenv("MF_EMAIL"); got != "warn@example.com" {
					caseT.Fatalf("MF_EMAIL = %q, want %q", got, "warn@example.com")
				}
			})
		}
	})
}

func TestLiveBulkRefreshAndDuplicateSkip_OfflineFixture(t *testing.T) {
	t.Run("MF_STATE_DIR unset shares one temp state dir across both runs", func(subT *testing.T) {
		unsetLiveTestEnv(subT, "MF_STATE_DIR", "MF_SECRETS_DIR")
		subT.Setenv("MF_EMAIL", testEmail)
		subT.Setenv("MF_PASSWORD", testPassword)
		subT.Setenv("MF_TOTP_SEED", testTOTPSeed)

		clk := clock.NewFixed(time.Date(2026, 4, 15, 10, 0, 0, 0, clock.Tokyo()))
		srv := newFakeMFServer(subT, clk)
		endpoints := mfclient.Endpoints{
			BaseURL:   srv.URL(),
			IDBaseURL: srv.URL(),
		}

		res1, res2, usedDir := runLiveBulkRefreshAndDuplicateSkip(subT, endpoints, srv.HTTPClient(), clk)
		if usedDir == "" {
			subT.Fatal("usedDir = empty, want non-empty temp dir")
		}
		if res1.Outcome != OutcomeAcknowledged {
			subT.Fatalf("res1.Outcome = %q, want %q", res1.Outcome, OutcomeAcknowledged)
		}
		if res2.Outcome != OutcomeSkippedAlreadyAcknowledged {
			subT.Fatalf("res2.Outcome = %q, want %q", res2.Outcome, OutcomeSkippedAlreadyAcknowledged)
		}

		srv.mu.Lock()
		refreshCalls := srv.refreshCalls
		srv.mu.Unlock()
		if refreshCalls != 1 {
			subT.Fatalf("srv.refreshCalls = %d, want 1", refreshCalls)
		}
	})

	t.Run("MF_STATE_DIR explicitly set persists acknowledged state across both runs", func(subT *testing.T) {
		unsetLiveTestEnv(subT, "MF_SECRETS_DIR")
		explicitDir := subT.TempDir()
		subT.Setenv("MF_STATE_DIR", explicitDir)
		subT.Setenv("MF_EMAIL", testEmail)
		subT.Setenv("MF_PASSWORD", testPassword)
		subT.Setenv("MF_TOTP_SEED", testTOTPSeed)

		clk := clock.NewFixed(time.Date(2026, 4, 15, 10, 0, 0, 0, clock.Tokyo()))
		srv := newFakeMFServer(subT, clk)
		endpoints := mfclient.Endpoints{
			BaseURL:   srv.URL(),
			IDBaseURL: srv.URL(),
		}

		res1, res2, usedDir := runLiveBulkRefreshAndDuplicateSkip(subT, endpoints, srv.HTTPClient(), clk)
		if usedDir != explicitDir {
			subT.Fatalf("usedDir = %q, want %q", usedDir, explicitDir)
		}
		if res1.Outcome != OutcomeAcknowledged {
			subT.Fatalf("res1.Outcome = %q, want %q", res1.Outcome, OutcomeAcknowledged)
		}
		if res2.Outcome != OutcomeSkippedAlreadyAcknowledged {
			subT.Fatalf("res2.Outcome = %q, want %q", res2.Outcome, OutcomeSkippedAlreadyAcknowledged)
		}

		srv.mu.Lock()
		refreshCalls := srv.refreshCalls
		srv.mu.Unlock()
		if refreshCalls != 1 {
			subT.Fatalf("srv.refreshCalls = %d, want 1", refreshCalls)
		}

		rec, err := state.NewStore(explicitDir).LoadRefreshRecord()
		if err != nil {
			subT.Fatalf("LoadRefreshRecord: %v", err)
		}
		if rec == nil {
			subT.Fatal("LoadRefreshRecord = nil, want non-nil record")
		}
		if rec.Status != state.StatusAcknowledged {
			subT.Fatalf("rec.Status = %q, want %q", rec.Status, state.StatusAcknowledged)
		}
	})
}
