# mf-pull

Automated Money Forward ME evening bulk refresh CLI for NAS cron execution in `Asia/Tokyo` (`cmd/`, `internal/`), using standard Go ecosystem libraries (`golang.org/x/net/html`, `golang.org/x/net/publicsuffix`, `github.com/pquerna/otp`, `github.com/gofrs/flock`, and `github.com/google/renameio/v2`).

## Project Layout

- `cmd/mf-pull`: CLI entrypoint (`refresh`, `check-login`, `import-session`, `status`)
- `internal/clock`: `Asia/Tokyo` date helpers, `SystemClock`, and thread-safe `FixedClock`
- `internal/totp`: RFC 6238 / RFC 4226 TOTP generator
- `internal/redact`: Thread-safe secret scrubber (raw, URL-encoded, headers) and `slog.Handler` wrapper
- `internal/secrets`: Lazy credential stores (`EnvStore`, `FileStore`, `CommandStore`)
- `internal/state`: Atomic `0600` file writes, `flock` concurrency guard, cookie store, and evening refresh/alert records
- `internal/alert`: Deduplicated alert delivery (`LogNotifier`, `WebhookNotifier`, `NopNotifier`)
- `internal/mfclient`: HTTP client for session verification, sign-in with submission-time TOTP, and bulk refresh acknowledgement
- `internal/runner`: Evening job orchestrator, offline acceptance test suite, and opt-in live tests

## Verification

```sh
make check   # runs go vet, go test -race -count=1 ./..., and golangci-lint run ./...
make build   # builds bin/mf-pull
```

## Configuration & Usage

Credentials can be provided via:
1. A `.env` file (auto-loaded from `./.env` when present, or explicitly via `-env-file` / `MF_ENV_FILE`):
   ```sh
   cp .env.example .env && chmod 600 .env
   ```
   Existing shell environment variables take precedence over `.env`.
2. Direct environment variables (`MF_EMAIL`, `MF_PASSWORD`, `MF_TOTP_SEED`).
3. An owner-only secrets directory (`-secrets-dir` / `MF_SECRETS_DIR` containing `email`, `password`, `totp_seed` with mode `0600`).

```sh
# Phase 1: check browser-free sign-in without triggering a refresh
bin/mf-pull check-login -state-dir /var/lib/mf-pull -secrets-dir /etc/mf-pull/secrets

# Normal evening cron job (Asia/Tokyo)
bin/mf-pull refresh -state-dir /var/lib/mf-pull -secrets-dir /etc/mf-pull/secrets

# Inspect sanitized status for the current state directory
bin/mf-pull status -state-dir /var/lib/mf-pull

# Bootstrap from exported cookies JSON
bin/mf-pull import-session -state-dir /var/lib/mf-pull -file cookies.json
```

Optional alert webhook: set `-webhook-url` or `MF_ALERT_WEBHOOK_URL`.

## Opt-in Live Checks

Live tests are skipped by default during `go test ./...`. `MF_LIVE_TEST=1` and `MF_LIVE_REFRESH=1` are read only from the invoking environment (they are ignored if placed in `.env`). Opt in explicitly from the NAS using the Make targets:

```sh
make live-login
make live-refresh
```

Once the invoking environment opt-in gate passes, `.env` is still loaded for credentials (with existing shell environment variables taking precedence).
