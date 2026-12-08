package runner

import (
	"log/slog"
	"os"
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

func TestLiveSignInFeasibility(t *testing.T) {
	_ = godotenv.Load("../../.env", ".env")
	if os.Getenv("MF_LIVE_TEST") != "1" {
		t.Skip("set MF_LIVE_TEST=1 to run live Money Forward sign-in check")
	}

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
	_ = godotenv.Load("../../.env", ".env")
	if os.Getenv("MF_LIVE_TEST") != "1" || os.Getenv("MF_LIVE_REFRESH") != "1" {
		t.Skip("set MF_LIVE_TEST=1 MF_LIVE_REFRESH=1 to run live bulk refresh check")
	}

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
