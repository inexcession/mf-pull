// Command mf-pull executes idempotent daily Money Forward account refreshes,
// login checks, session cookie imports, and status inspection.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/joho/godotenv"

	"mf-pull/internal/alert"
	"mf-pull/internal/clock"
	"mf-pull/internal/mfclient"
	"mf-pull/internal/redact"
	"mf-pull/internal/runner"
	"mf-pull/internal/secrets"
	"mf-pull/internal/state"
)

const (
	exitSuccess = 0
	exitRuntime = 1
	exitUsage   = 2

	defaultTimeout = 60 * time.Second
	maxImportBytes = 10 << 20 // 10 MiB
	maxEnvBytes    = 1 << 20  // 1 MiB
)

var errImportTooLarge = errors.New("session cookies input exceeds maximum allowed size")

type runOptions struct {
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
	httpClient *http.Client
	clock      clock.Clock
}

type cliConfig struct {
	envFile    string
	stateDir   string
	secretsDir string
	baseURL    string
	idBaseURL  string
	webhookURL string
	timeout    time.Duration
	importFile string
}

type refreshOutput struct {
	TokyoDate       string         `json:"tokyo_date"`
	Outcome         runner.Outcome `json:"outcome"`
	Reauthenticated bool           `json:"reauthenticated"`
	AckSummary      string         `json:"ack_summary"`
}

type checkLoginOutput struct {
	TokyoDate string `json:"tokyo_date"`
	Status    string `json:"status"`
}

type importSessionOutput struct {
	Imported int    `json:"imported"`
	Path     string `json:"path"`
}

type statusOutput struct {
	TokyoDate     string               `json:"tokyo_date"`
	RefreshRecord *state.RefreshRecord `json:"refresh_record"`
	AlertState    state.AlertState     `json:"alert_state"`
}

func main() {
	os.Exit(realMain())
}

func realMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, os.Args[1:], os.Stdout, os.Stderr)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithIO(ctx, args, os.Stdin, stdout, stderr)
}

func runWithIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithOptions(ctx, args, runOptions{
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
	})
}

func runWithOptions(ctx context.Context, args []string, opts runOptions) int {
	if opts.stdin == nil {
		opts.stdin = os.Stdin
	}
	if opts.stdout == nil {
		opts.stdout = io.Discard
	}
	if opts.stderr == nil {
		opts.stderr = io.Discard
	}
	if opts.clock == nil {
		opts.clock = clock.SystemClock{}
	}

	subcmd := "refresh"
	subArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		subcmd = args[0]
		subArgs = args[1:]
	}

	switch subcmd {
	case "refresh", "check-login", "import-session", "status":
	default:
		_, _ = fmt.Fprintf(opts.stderr, "unknown subcommand %q\n\n", subcmd)
		printUsage(opts.stderr)
		return exitUsage
	}

	cfg, setFlags, code := parseFlags(subcmd, subArgs, opts.stderr)
	if code != exitSuccess {
		return code
	}

	scrubber := redact.NewScrubber()
	logger := slog.New(redact.NewSlogHandler(
		slog.NewJSONHandler(opts.stderr, &slog.HandlerOptions{Level: slog.LevelInfo}),
		scrubber,
	))

	if err := loadEnvConfig(ctx, cfg.envFile, logger, scrubber); err != nil {
		logger.ErrorContext(ctx, "load env file failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}
	applyEnvDefaults(&cfg, setFlags)
	if cfg.webhookURL != "" {
		scrubber.Add(cfg.webhookURL)
	}
	if strings.TrimSpace(cfg.stateDir) == "" {
		_, _ = fmt.Fprintln(opts.stderr, "invalid -state-dir: must not be empty")
		return exitUsage
	}

	runCtx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	switch subcmd {
	case "refresh":
		return runRefresh(runCtx, cfg, opts, logger, scrubber)
	case "check-login":
		return runCheckLogin(runCtx, cfg, opts, logger, scrubber)
	case "import-session":
		return runImportSession(runCtx, cfg, opts, logger, scrubber)
	case "status":
		return runStatus(runCtx, cfg, opts, logger, scrubber)
	default:
		printUsage(opts.stderr)
		return exitUsage
	}
}

func parseFlags(subcmd string, args []string, stderr io.Writer) (cliConfig, map[string]bool, int) {
	cfg := cliConfig{
		envFile: os.Getenv("MF_ENV_FILE"),
		timeout: defaultTimeout,
	}

	fs := flag.NewFlagSet(subcmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.envFile, "env-file", cfg.envFile, "path to .env file (env MF_ENV_FILE; defaults to ./.env if present)")
	fs.StringVar(&cfg.stateDir, "state-dir", "", "state directory path (env MF_STATE_DIR)")
	fs.StringVar(&cfg.secretsDir, "secrets-dir", "", "secrets directory path (env MF_SECRETS_DIR)")
	fs.StringVar(&cfg.baseURL, "base-url", "", "Money Forward base URL override (env MF_BASE_URL)")
	fs.StringVar(&cfg.idBaseURL, "id-base-url", "", "Money Forward ID base URL override (env MF_ID_BASE_URL)")
	fs.StringVar(&cfg.webhookURL, "webhook-url", "", "alert webhook URL (env MF_ALERT_WEBHOOK_URL)")
	fs.DurationVar(&cfg.timeout, "timeout", cfg.timeout, "command execution timeout")
	if subcmd == "import-session" {
		fs.StringVar(&cfg.importFile, "file", "", "JSON cookie file path (empty or '-' reads from stdin)")
	}

	if err := fs.Parse(args); err != nil {
		return cliConfig{}, nil, exitUsage
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected arguments for %s: %v\n", subcmd, fs.Args())
		fs.Usage()
		return cliConfig{}, nil, exitUsage
	}
	if cfg.timeout <= 0 {
		_, _ = fmt.Fprintln(stderr, "invalid -timeout: must be positive")
		return cliConfig{}, nil, exitUsage
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	return cfg, setFlags, exitSuccess
}

func applyEnvDefaults(cfg *cliConfig, setFlags map[string]bool) {
	if !setFlags["state-dir"] {
		cfg.stateDir = envOrDefault("MF_STATE_DIR", "./state")
	}
	if !setFlags["secrets-dir"] {
		cfg.secretsDir = os.Getenv("MF_SECRETS_DIR")
	}
	if !setFlags["base-url"] {
		cfg.baseURL = os.Getenv("MF_BASE_URL")
	}
	if !setFlags["id-base-url"] {
		cfg.idBaseURL = os.Getenv("MF_ID_BASE_URL")
	}
	if !setFlags["webhook-url"] {
		cfg.webhookURL = os.Getenv("MF_ALERT_WEBHOOK_URL")
	}
}

func loadEnvConfig(ctx context.Context, envFile string, logger *slog.Logger, scrubber *redact.Scrubber) error {
	path := strings.TrimSpace(envFile)
	explicit := path != ""
	if !explicit {
		path = ".env"
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open env file %q: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat env file %q: %w", path, err)
	}
	if info.IsDir() {
		if !explicit {
			return nil
		}
		return fmt.Errorf("env file %q is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("env file %q is not a regular file", path)
	}
	if !isEnvFileModeSecure(info.Mode()) {
		logger.WarnContext(ctx, "env file permissions are broader than 0600; recommend chmod 600",
			slog.String("path", path),
			slog.String("mode", formatEnvFileMode(info.Mode())),
		)
	}
	if info.Size() > maxEnvBytes {
		return fmt.Errorf("env file %q exceeds maximum allowed size", path)
	}

	raw, readErr := io.ReadAll(io.LimitReader(f, maxEnvBytes+1))
	if readErr != nil {
		return fmt.Errorf("read env file %q: %w", path, readErr)
	}
	if int64(len(raw)) > maxEnvBytes {
		return fmt.Errorf("env file %q exceeds maximum allowed size", path)
	}

	envMap, parseErr := godotenv.UnmarshalBytes(raw)
	if parseErr != nil {
		return fmt.Errorf("parse env file %q: invalid syntax", path)
	}

	for k, v := range envMap {
		if _, exists := os.LookupEnv(k); exists {
			continue
		}
		if setErr := os.Setenv(k, v); setErr != nil {
			return fmt.Errorf("apply env file %q key %q: %w", path, k, setErr)
		}
	}

	for _, key := range []string{"MF_PASSWORD", "MF_TOTP_SEED"} {
		if val := os.Getenv(key); val != "" {
			scrubber.Add(val)
		}
	}
	return nil
}

func isEnvFileModeSecure(mode os.FileMode) bool {
	return (mode.Perm()&^0o600) == 0 &&
		(mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)) == 0
}

func formatEnvFileMode(mode os.FileMode) string {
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

func runRefresh(ctx context.Context, cfg cliConfig, opts runOptions, logger *slog.Logger, scrubber *redact.Scrubber) int {
	r, err := buildRunner(cfg, opts, logger, scrubber)
	if err != nil {
		logger.ErrorContext(ctx, "initialize refresh runner failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}

	res, runErr := r.Run(ctx)
	out := refreshOutput{
		TokyoDate:       res.TokyoDate,
		Outcome:         res.Outcome,
		Reauthenticated: res.Reauthenticated,
		AckSummary:      scrubber.Scrub(res.AckSummary),
	}
	if writeErr := writeJSON(opts.stdout, out); writeErr != nil {
		logger.ErrorContext(ctx, "write refresh output failed", slog.Any("error", scrubber.ScrubError(writeErr)))
		return exitRuntime
	}
	if runErr != nil {
		logger.ErrorContext(ctx, "refresh failed", slog.Any("error", scrubber.ScrubError(runErr)))
		return exitRuntime
	}
	return exitSuccess
}

func runCheckLogin(ctx context.Context, cfg cliConfig, opts runOptions, logger *slog.Logger, scrubber *redact.Scrubber) int {
	r, err := buildRunner(cfg, opts, logger, scrubber)
	if err != nil {
		logger.ErrorContext(ctx, "initialize check-login runner failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}

	if err := r.CheckLogin(ctx); err != nil {
		logger.ErrorContext(ctx, "check-login failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}

	out := checkLoginOutput{
		TokyoDate: clock.TokyoDate(opts.clock.Now()),
		Status:    "ok",
	}
	if err := writeJSON(opts.stdout, out); err != nil {
		logger.ErrorContext(ctx, "write check-login output failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}
	return exitSuccess
}

func runImportSession(ctx context.Context, cfg cliConfig, opts runOptions, logger *slog.Logger, scrubber *redact.Scrubber) int {
	var (
		data []byte
		err  error
	)
	if cfg.importFile == "" || cfg.importFile == "-" {
		data, err = io.ReadAll(io.LimitReader(opts.stdin, maxImportBytes+1))
		if err != nil {
			logger.ErrorContext(ctx, "read session cookies from stdin failed", slog.Any("error", scrubber.ScrubError(err)))
			return exitRuntime
		}
		if int64(len(data)) > maxImportBytes {
			err = errImportTooLarge
		}
	} else {
		data, err = readImportFile(cfg.importFile, maxImportBytes)
	}

	if errors.Is(err, errImportTooLarge) {
		logger.ErrorContext(ctx, "session cookies input exceeds maximum allowed size")
		return exitRuntime
	}
	if err != nil {
		logger.ErrorContext(ctx, "read session cookies file failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}

	cookies, err := decodeImportedCookies(data)
	if err != nil {
		logger.ErrorContext(ctx, "decode session cookies JSON failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}

	for _, c := range cookies {
		if c.Value != "" {
			scrubber.Add(c.Value)
		}
	}

	lock, err := state.TryAcquireLock(cfg.stateDir)
	if err != nil {
		logger.ErrorContext(ctx, "acquire state lock failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}
	defer func() {
		if relErr := lock.Release(); relErr != nil {
			logger.WarnContext(ctx, "release lock failed", slog.Any("error", relErr))
		}
	}()

	store := state.NewStore(cfg.stateDir)
	if err := store.Cookies().Save(cookies); err != nil {
		logger.ErrorContext(ctx, "save session cookies failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}

	out := importSessionOutput{
		Imported: len(cookies),
		Path:     store.Cookies().Path(),
	}
	if err := writeJSON(opts.stdout, out); err != nil {
		logger.ErrorContext(ctx, "write import-session output failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}
	return exitSuccess
}

func readImportFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("import file %q is not a regular file", path)
	}
	if info.Size() > maxBytes {
		return nil, errImportTooLarge
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errImportTooLarge
	}
	return data, nil
}

var supportedCookieFields = map[string]struct{}{
	"name":             {},
	"value":            {},
	"path":             {},
	"domain":           {},
	"host_only":        {},
	"expires":          {},
	"secure":           {},
	"http_only":        {},
	"same_site":        {},
	"hostOnly":         {},
	"expirationDate":   {},
	"httpOnly":         {},
	"sameSite":         {},
	"session":          {},
	"storeId":          {},
	"id":               {},
	"firstPartyDomain": {},
	"partitionKey":     {},
}

func decodeImportedCookies(data []byte) ([]state.StoredCookie, error) {
	var rawElements []json.RawMessage
	if err := json.Unmarshal(data, &rawElements); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return nil, errors.New("cookies JSON must be an array")
		}
		return nil, fmt.Errorf("invalid cookies JSON: %w", err)
	}
	if rawElements == nil {
		return nil, errors.New("cookies JSON must be an array")
	}

	cookies := make([]state.StoredCookie, 0, len(rawElements))
	for i, rawElem := range rawElements {
		cookie, err := decodeImportedCookie(rawElem, i)
		if err != nil {
			return nil, err
		}
		cookies = append(cookies, cookie)
	}
	return cookies, nil
}

func decodeImportedCookie(rawElem json.RawMessage, index int) (state.StoredCookie, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(rawElem, &obj); err != nil || obj == nil {
		return state.StoredCookie{}, fmt.Errorf("cookie at index %d must be a JSON object", index)
	}

	var unsupported []string
	for k := range obj {
		if _, ok := supportedCookieFields[k]; !ok {
			unsupported = append(unsupported, k)
		}
	}
	if len(unsupported) > 0 {
		slices.Sort(unsupported)
		return state.StoredCookie{}, fmt.Errorf("cookie at index %d contains unsupported field %q", index, unsupported[0])
	}

	var c state.StoredCookie
	var err error
	if raw, ok := obj["name"]; ok {
		if c.Name, err = decodeCookieString(raw, index, "name"); err != nil {
			return state.StoredCookie{}, err
		}
	}
	if strings.TrimSpace(c.Name) == "" {
		return state.StoredCookie{}, fmt.Errorf("cookie at index %d has empty cookie name", index)
	}

	if raw, ok := obj["value"]; ok {
		if c.Value, err = decodeCookieString(raw, index, "value"); err != nil {
			return state.StoredCookie{}, err
		}
	}
	if raw, ok := obj["path"]; ok {
		if c.Path, err = decodeCookieString(raw, index, "path"); err != nil {
			return state.StoredCookie{}, err
		}
	}
	if raw, ok := obj["domain"]; ok {
		if c.Domain, err = decodeCookieString(raw, index, "domain"); err != nil {
			return state.StoredCookie{}, err
		}
	}
	if raw, ok := obj["secure"]; ok {
		if c.Secure, err = decodeCookieBool(raw, index, "secure"); err != nil {
			return state.StoredCookie{}, err
		}
	}

	if c.HostOnly, err = resolveBoolPair(obj, index, "host_only", "hostOnly"); err != nil {
		return state.StoredCookie{}, err
	}
	if c.HttpOnly, err = resolveBoolPair(obj, index, "http_only", "httpOnly"); err != nil {
		return state.StoredCookie{}, err
	}
	if c.SameSite, err = resolveSameSite(obj, index); err != nil {
		return state.StoredCookie{}, err
	}
	if c.Expires, err = resolveCookieExpiration(obj, index); err != nil {
		return state.StoredCookie{}, err
	}

	return c, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func decodeCookieString(raw json.RawMessage, index int, field string) (string, error) {
	if isJSONNull(raw) {
		return "", fmt.Errorf("cookie at index %d field %q must be a string", index, field)
	}
	var val string
	if err := json.Unmarshal(raw, &val); err != nil {
		return "", fmt.Errorf("cookie at index %d field %q must be a string", index, field)
	}
	return val, nil
}

func decodeCookieBool(raw json.RawMessage, index int, field string) (bool, error) {
	if isJSONNull(raw) {
		return false, fmt.Errorf("cookie at index %d field %q must be a boolean", index, field)
	}
	var val bool
	if err := json.Unmarshal(raw, &val); err != nil {
		return false, fmt.Errorf("cookie at index %d field %q must be a boolean", index, field)
	}
	return val, nil
}

func resolveBoolPair(obj map[string]json.RawMessage, index int, nativeKey, browserKey string) (bool, error) {
	nativeRaw, hasNative := obj[nativeKey]
	browserRaw, hasBrowser := obj[browserKey]

	var nativeVal, browserVal bool
	var err error
	if hasNative {
		if nativeVal, err = decodeCookieBool(nativeRaw, index, nativeKey); err != nil {
			return false, err
		}
	}
	if hasBrowser {
		if browserVal, err = decodeCookieBool(browserRaw, index, browserKey); err != nil {
			return false, err
		}
	}
	if hasNative && hasBrowser && nativeVal != browserVal {
		return false, fmt.Errorf("cookie at index %d has conflicting %s and %s fields", index, nativeKey, browserKey)
	}
	if hasNative {
		return nativeVal, nil
	}
	return browserVal, nil
}

func resolveSameSite(obj map[string]json.RawMessage, index int) (http.SameSite, error) {
	nativeRaw, hasNative := obj["same_site"]
	browserRaw, hasBrowser := obj["sameSite"]

	var nativeVal, browserVal http.SameSite
	var err error
	if hasNative {
		if nativeVal, err = decodeSameSiteInt(nativeRaw, index, "same_site"); err != nil {
			return 0, err
		}
	}
	if hasBrowser {
		if browserVal, err = decodeBrowserSameSite(browserRaw, index); err != nil {
			return 0, err
		}
	}
	if hasNative && hasBrowser && nativeVal != browserVal {
		return 0, fmt.Errorf("cookie at index %d has conflicting same_site and sameSite fields", index)
	}
	if hasNative {
		return nativeVal, nil
	}
	return browserVal, nil
}

func decodeSameSiteInt(raw json.RawMessage, index int, field string) (http.SameSite, error) {
	if isJSONNull(raw) {
		return 0, fmt.Errorf("cookie at index %d field %q has invalid value", index, field)
	}
	var val int
	if err := json.Unmarshal(raw, &val); err != nil {
		return 0, fmt.Errorf("cookie at index %d field %q has invalid value", index, field)
	}
	if val < 0 || val > int(http.SameSiteNoneMode) {
		return 0, fmt.Errorf("cookie at index %d field %q is out of range", index, field)
	}
	return http.SameSite(val), nil
}

func decodeBrowserSameSite(raw json.RawMessage, index int) (http.SameSite, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, fmt.Errorf("cookie at index %d field %q has invalid type", index, "sameSite")
	}
	if trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return 0, fmt.Errorf("cookie at index %d field %q must be a string or integer", index, "sameSite")
		}
		switch strings.ToLower(str) {
		case "", "unspecified":
			return 0, nil
		case "default":
			return http.SameSiteDefaultMode, nil
		case "lax":
			return http.SameSiteLaxMode, nil
		case "strict":
			return http.SameSiteStrictMode, nil
		case "none", "no_restriction":
			return http.SameSiteNoneMode, nil
		default:
			return 0, fmt.Errorf("cookie at index %d field %q has unrecognized value", index, "sameSite")
		}
	}
	return decodeSameSiteInt(trimmed, index, "sameSite")
}

func resolveCookieExpiration(obj map[string]json.RawMessage, index int) (time.Time, error) {
	const (
		minUnixSeconds = -62135596800.0 // 0001-01-01T00:00:00Z
		maxUnixSeconds = 253402300800.0 // 10000-01-01T00:00:00Z
	)

	nativeRaw, hasNative := obj["expires"]
	browserRaw, hasBrowser := obj["expirationDate"]

	var nativeExpires time.Time
	if hasNative && !isJSONNull(nativeRaw) {
		if err := json.Unmarshal(nativeRaw, &nativeExpires); err != nil {
			return time.Time{}, fmt.Errorf("cookie at index %d field %q must be an RFC3339 timestamp", index, "expires")
		}
	}

	var browserExpires time.Time
	if hasBrowser && !isJSONNull(browserRaw) {
		var num float64
		if err := json.Unmarshal(browserRaw, &num); err != nil {
			return time.Time{}, fmt.Errorf("cookie at index %d field %q must be a finite number", index, "expirationDate")
		}
		if math.IsNaN(num) || math.IsInf(num, 0) || num <= minUnixSeconds || num >= maxUnixSeconds {
			return time.Time{}, fmt.Errorf("cookie at index %d field %q is out of range", index, "expirationDate")
		}
		sec, frac := math.Modf(num)
		browserExpires = time.Unix(int64(sec), int64(math.Round(frac*1e9))).UTC()
		if browserExpires.IsZero() || browserExpires.Year() < 1 || browserExpires.Year() > 9999 {
			return time.Time{}, fmt.Errorf("cookie at index %d field %q is out of range", index, "expirationDate")
		}
	}

	if hasNative && hasBrowser {
		if nativeExpires.IsZero() != browserExpires.IsZero() {
			return time.Time{}, fmt.Errorf("cookie at index %d has conflicting expires and expirationDate fields", index)
		}
		if !nativeExpires.IsZero() {
			diff := nativeExpires.Sub(browserExpires)
			if diff < 0 {
				diff = -diff
			}
			if diff >= time.Second {
				return time.Time{}, fmt.Errorf("cookie at index %d has conflicting expires and expirationDate fields", index)
			}
		}
	}

	var expires time.Time
	if hasNative && !nativeExpires.IsZero() {
		expires = nativeExpires
	} else if hasBrowser {
		expires = browserExpires
	}

	if sessionRaw, hasSession := obj["session"]; hasSession {
		isSession, err := decodeCookieBool(sessionRaw, index, "session")
		if err != nil {
			return time.Time{}, err
		}
		if isSession && !expires.IsZero() {
			return time.Time{}, fmt.Errorf("cookie at index %d has conflicting session and expiration fields", index)
		}
	}

	return expires, nil
}

func runStatus(ctx context.Context, cfg cliConfig, opts runOptions, logger *slog.Logger, scrubber *redact.Scrubber) int {
	store := state.NewStore(cfg.stateDir)

	rec, err := store.LoadRefreshRecord()
	if err != nil {
		logger.ErrorContext(ctx, "load refresh record failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}
	if rec != nil {
		sanitized := *rec
		sanitized.AckSummary = scrubber.Scrub(sanitized.AckSummary)
		sanitized.LastErrorCategory = scrubber.Scrub(sanitized.LastErrorCategory)
		rec = &sanitized
	}

	alertSt, err := store.LoadAlertState()
	if err != nil {
		logger.ErrorContext(ctx, "load alert state failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}
	alertSt.Key = scrubber.Scrub(alertSt.Key)

	out := statusOutput{
		TokyoDate:     clock.TokyoDate(opts.clock.Now()),
		RefreshRecord: rec,
		AlertState:    alertSt,
	}
	if err := writeJSON(opts.stdout, out); err != nil {
		logger.ErrorContext(ctx, "write status output failed", slog.Any("error", scrubber.ScrubError(err)))
		return exitRuntime
	}
	return exitSuccess
}

func buildRunner(cfg cliConfig, opts runOptions, logger *slog.Logger, scrubber *redact.Scrubber) (*runner.Runner, error) {
	store := state.NewStore(cfg.stateDir)

	var creds secrets.Store
	if cfg.secretsDir != "" {
		creds = secrets.NewFileStore(cfg.secretsDir)
	} else {
		creds = secrets.NewEnvStore("MF_")
	}

	ep := mfclient.DefaultEndpoints()
	if cfg.baseURL != "" {
		ep.BaseURL = cfg.baseURL
		if cfg.idBaseURL == "" {
			ep.IDBaseURL = ""
		}
	}
	if cfg.idBaseURL != "" {
		ep.IDBaseURL = cfg.idBaseURL
	}

	target, err := state.NormalizeEndpointTarget(ep.BaseURL, ep.IDBaseURL)
	if err != nil {
		return nil, fmt.Errorf("normalize endpoint target: %w", err)
	}

	var innerNotifier alert.Notifier
	if cfg.webhookURL != "" {
		innerNotifier = alert.NewWebhookNotifier(cfg.webhookURL, opts.httpClient)
	} else {
		innerNotifier = alert.NewLogNotifier(logger)
	}
	notifier := alert.NewDedupNotifier(
		innerNotifier,
		&runner.AlertStateAdapter{Store: store},
		scrubber,
		opts.clock.Now,
	)

	r, err := runner.New(runner.Config{
		Store: store,
		ClientFactory: func(initialCookies []state.StoredCookie) (runner.MFClient, error) {
			client, clientErr := mfclient.New(mfclient.Config{
				Endpoints:      ep,
				HTTPClient:     opts.httpClient,
				Clock:          opts.clock,
				Scrubber:       scrubber,
				Logger:         logger,
				InitialCookies: initialCookies,
			})
			if clientErr != nil {
				return nil, fmt.Errorf("create mfclient: %w", clientErr)
			}
			return client, nil
		},
		Creds:    creds,
		Clock:    opts.clock,
		Notifier: notifier,
		Logger:   logger,
		Target:   target,
	})
	if err != nil {
		return nil, fmt.Errorf("create runner: %w", err)
	}
	return r, nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("encode JSON output: %w", err)
	}
	return nil
}

func envOrDefault(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: mf-pull [subcommand] [flags]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Subcommands:")
	_, _ = fmt.Fprintln(w, "  refresh          Run idempotent daily bulk refresh (default)")
	_, _ = fmt.Fprintln(w, "  check-login      Verify sign-in without submitting a refresh")
	_, _ = fmt.Fprintln(w, "  import-session   Import session cookies JSON from -file or stdin")
	_, _ = fmt.Fprintln(w, "  status           Print sanitized refresh and alert state as JSON")
}
