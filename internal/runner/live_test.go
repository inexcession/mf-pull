package runner

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joho/godotenv"

	"mf-pull/internal/alert"
	"mf-pull/internal/clock"
	"mf-pull/internal/mfclient"
	"mf-pull/internal/redact"
	"mf-pull/internal/secrets"
	"mf-pull/internal/state"
)

func newLiveRunner(t *testing.T) (*Runner, *state.Store) {
	t.Helper()

	stateDir := strings.TrimSpace(os.Getenv("MF_STATE_DIR"))
	if stateDir == "" {
		stateDir = t.TempDir()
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

	initialCookies, err := store.Cookies().Load()
	if err != nil {
		t.Fatalf("load cookies: %v", err)
	}

	client, err := mfclient.New(mfclient.Config{
		Endpoints:      mfclient.DefaultEndpoints(),
		Clock:          clock.SystemClock{},
		Scrubber:       scrubber,
		Logger:         logger,
		InitialCookies: initialCookies,
	})
	if err != nil {
		t.Fatalf("mfclient.New: %v", err)
	}

	clk := clock.SystemClock{}
	notifier := alert.NewDedupNotifier(
		alert.NewLogNotifier(logger),
		&AlertStateAdapter{Store: store},
		scrubber,
		clk.Now,
	)

	r, err := New(Config{
		Store:           store,
		Client:          client,
		Creds:           creds,
		Clock:           clk,
		Notifier:        notifier,
		Logger:          logger,
		HasSavedSession: len(initialCookies) > 0,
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

	for _, path := range paths {
		values, err := godotenv.Read(path)
		if err != nil {
			continue
		}
		for k, v := range values {
			if k == "MF_LIVE_TEST" || k == "MF_LIVE_REFRESH" {
				continue
			}
			if _, exists := os.LookupEnv(k); exists {
				continue
			}
			t.Setenv(k, v)
		}
	}
}

func TestLiveSignInFeasibility(t *testing.T) {
	if !liveSignInEnabled() {
		t.Skip("set MF_LIVE_TEST=1 to run live Money Forward sign-in check")
	}
	loadLiveDotenv(t, "../../.env", ".env")

	r, store := newLiveRunner(t)
	if err := r.CheckLogin(t.Context()); err != nil {
		t.Fatalf("CheckLogin failed: %v", err)
	}

	cookies, err := store.Cookies().Load()
	if err != nil {
		t.Fatalf("load persisted cookies: %v", err)
	}
	t.Logf("live CheckLogin succeeded: cookies_saved=%d", len(cookies))
}

func TestLiveBulkRefreshAndDuplicateSkip(t *testing.T) {
	if !liveRefreshEnabled() {
		t.Skip("set MF_LIVE_TEST=1 MF_LIVE_REFRESH=1 to run live bulk refresh check")
	}
	loadLiveDotenv(t, "../../.env", ".env")

	r1, _ := newLiveRunner(t)
	res1, err := r1.Run(t.Context())
	if err != nil {
		t.Fatalf("first live Run failed: %v", err)
	}
	if res1.Outcome != OutcomeAcknowledged {
		t.Fatalf("first live Run Outcome = %q, want %q", res1.Outcome, OutcomeAcknowledged)
	}
	t.Logf(
		"live Run 1 succeeded: tokyo_date=%s outcome=%s reauthenticated=%t ack_summary=%q",
		res1.TokyoDate,
		res1.Outcome,
		res1.Reauthenticated,
		res1.AckSummary,
	)

	r2, _ := newLiveRunner(t)
	res2, err := r2.Run(t.Context())
	if err != nil {
		t.Fatalf("second live Run failed: %v", err)
	}
	if res2.Outcome != OutcomeSkippedAlreadyAcknowledged {
		t.Fatalf("second live Run Outcome = %q, want %q", res2.Outcome, OutcomeSkippedAlreadyAcknowledged)
	}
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
}
