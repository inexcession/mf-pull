package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnvStore(t *testing.T) {
	for _, k := range []string{"MF_EMAIL", "MF_PASSWORD", "MF_TOTP_SEED", "CUSTOM_EMAIL"} {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("Unsetenv(%s): %v", k, err)
		}
	}

	store := NewEnvStore("")

	if _, err := store.Email(t.Context()); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("missing Email() err = %v, want ErrSecretNotFound", err)
	}

	t.Setenv("MF_EMAIL", "  user@example.com\n")
	t.Setenv("MF_PASSWORD", "\tpass-1234\r\n")
	t.Setenv("MF_TOTP_SEED", " JBSWY3DPEHPK3PXP ")

	email, err := store.Email(t.Context())
	if err != nil || email != "user@example.com" {
		t.Fatalf("Email() = (%q, %v), want (%q, nil)", email, err, "user@example.com")
	}

	// Verify lazy lookup reflects updated environment value.
	t.Setenv("MF_EMAIL", "updated@example.com")
	email, err = store.Email(t.Context())
	if err != nil || email != "updated@example.com" {
		t.Fatalf("lazy Email() = (%q, %v), want (%q, nil)", email, err, "updated@example.com")
	}

	pass, err := store.Password(t.Context())
	if err != nil || pass != "\tpass-1234\r\n" {
		t.Fatalf("Password() = (%q, %v), want (%q, nil)", pass, err, "\tpass-1234\r\n")
	}

	t.Setenv("MF_PASSWORD", "  pass-1234  ")
	pass, err = store.Password(t.Context())
	if err != nil || pass != "  pass-1234  " {
		t.Fatalf("spaced Password() = (%q, %v), want (%q, nil)", pass, err, "  pass-1234  ")
	}

	seed, err := store.TOTPSeed(t.Context())
	if err != nil || seed != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("TOTPSeed() = (%q, %v), want (%q, nil)", seed, err, "JBSWY3DPEHPK3PXP")
	}

	t.Setenv("MF_PASSWORD", "")
	if _, passErr := store.Password(t.Context()); !errors.Is(passErr, ErrSecretNotFound) {
		t.Fatalf("empty Password() err = %v, want ErrSecretNotFound", passErr)
	}

	if unsetErr := os.Unsetenv("MF_PASSWORD"); unsetErr != nil {
		t.Fatalf("Unsetenv(MF_PASSWORD): %v", unsetErr)
	}
	if _, passErr := store.Password(t.Context()); !errors.Is(passErr, ErrSecretNotFound) {
		t.Fatalf("unset Password() err = %v, want ErrSecretNotFound", passErr)
	}

	t.Setenv("MF_EMAIL", "   \n")
	if _, emailErr := store.Email(t.Context()); !errors.Is(emailErr, ErrSecretNotFound) {
		t.Fatalf("whitespace Email() err = %v, want ErrSecretNotFound", emailErr)
	}

	t.Setenv("MF_TOTP_SEED", " \t\r\n")
	if _, seedErr := store.TOTPSeed(t.Context()); !errors.Is(seedErr, ErrSecretNotFound) {
		t.Fatalf("whitespace TOTPSeed() err = %v, want ErrSecretNotFound", seedErr)
	}

	custom := NewEnvStore("CUSTOM_")
	t.Setenv("CUSTOM_EMAIL", "custom@example.com")
	email, err = custom.Email(t.Context())
	if err != nil || email != "custom@example.com" {
		t.Fatalf("custom Email() = (%q, %v), want (%q, nil)", email, err, "custom@example.com")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := store.Email(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
	}
}

func TestFileStore(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	store := NewFileStore(dir)

	if _, err := store.Email(t.Context()); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("missing file Email() err = %v, want ErrSecretNotFound", err)
	}

	emailPath := filepath.Join(dir, "email")
	if err := os.WriteFile(emailPath, []byte("user@example.com\r\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(email): %v", err)
	}
	passPath := filepath.Join(dir, "password")
	if err := os.WriteFile(passPath, []byte("  leading-space-ok\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(password): %v", err)
	}
	seedPath := filepath.Join(dir, "totp_seed")
	if err := os.WriteFile(seedPath, []byte("JBSWY3DPEHPK3PXP\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(totp_seed): %v", err)
	}

	email, err := store.Email(t.Context())
	if err != nil || email != "user@example.com" {
		t.Fatalf("Email() = (%q, %v), want (%q, nil)", email, err, "user@example.com")
	}

	pass, err := store.Password(t.Context())
	if err != nil || pass != "  leading-space-ok" {
		t.Fatalf("Password() = (%q, %v), want (%q, nil)", pass, err, "  leading-space-ok")
	}

	// Verify lazy re-read after updating file.
	if writeErr := os.WriteFile(emailPath, []byte("second@example.com\n"), 0o600); writeErr != nil {
		t.Fatalf("WriteFile(email update): %v", writeErr)
	}
	email, err = store.Email(t.Context())
	if err != nil || email != "second@example.com" {
		t.Fatalf("lazy Email() = (%q, %v), want (%q, nil)", email, err, "second@example.com")
	}

	// 0644 must be rejected with ErrInsecurePermissions.
	if _, seedErr := store.TOTPSeed(t.Context()); !errors.Is(seedErr, ErrInsecurePermissions) {
		t.Fatalf("0644 TOTPSeed() err = %v, want ErrInsecurePermissions", seedErr)
	}

	// Fixing permissions to 0600 allows reading.
	if chmodErr := os.Chmod(seedPath, 0o600); chmodErr != nil {
		t.Fatalf("Chmod(totp_seed): %v", chmodErr)
	}
	seed, err := store.TOTPSeed(t.Context())
	if err != nil || seed != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("0600 TOTPSeed() = (%q, %v), want (%q, nil)", seed, err, "JBSWY3DPEHPK3PXP")
	}

	// Reject directories even with 0700 permissions.
	subDir := t.TempDir()
	if mkdirErr := os.Mkdir(filepath.Join(subDir, "email"), 0o700); mkdirErr != nil {
		t.Fatalf("Mkdir: %v", mkdirErr)
	}
	dirStore := NewFileStore(subDir)
	if _, err := dirStore.Email(t.Context()); err == nil {
		t.Fatal("directory Email() returned nil error, want error")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := store.Email(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
	}
}

func TestCommandStore(t *testing.T) {
	t.Setenv("GO_WANT_HELPER_PROCESS", "1")
	t.Setenv("MF_HELPER_LITERAL_CHECK", "should-not-expand")

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable(): %v", err)
	}

	store := NewCommandStore(CommandSpec{
		Email:    []string{exe, "-test.run=^TestSecretsHelperProcess$", "--", "ok", "user@example.com\r\n"},
		Password: []string{exe, "-test.run=^TestSecretsHelperProcess$", "--", "ok", "$MF_HELPER_LITERAL_CHECK\n"},
		TOTPSeed: nil,
	})

	email, err := store.Email(t.Context())
	if err != nil || email != "user@example.com" {
		t.Fatalf("Email() = (%q, %v), want (%q, nil)", email, err, "user@example.com")
	}

	// Verify no shell expansion occurs.
	pass, err := store.Password(t.Context())
	if err != nil || pass != "$MF_HELPER_LITERAL_CHECK" {
		t.Fatalf("Password() = (%q, %v), want (%q, nil)", pass, err, "$MF_HELPER_LITERAL_CHECK")
	}

	// Unconfigured command returns ErrSecretNotFound.
	if _, seedErr := store.TOTPSeed(t.Context()); !errors.Is(seedErr, ErrSecretNotFound) {
		t.Fatalf("unconfigured TOTPSeed() err = %v, want ErrSecretNotFound", seedErr)
	}

	// Empty stdout returns ErrSecretNotFound.
	emptyStore := NewCommandStore(CommandSpec{
		Email: []string{exe, "-test.run=^TestSecretsHelperProcess$", "--", "ok", "\r\n"},
	})
	if _, emptyErr := emptyStore.Email(t.Context()); !errors.Is(emptyErr, ErrSecretNotFound) {
		t.Fatalf("empty output Email() err = %v, want ErrSecretNotFound", emptyErr)
	}

	// Failing command returns error without leaking stdout.
	failStore := NewCommandStore(CommandSpec{
		Email: []string{exe, "-test.run=^TestSecretsHelperProcess$", "--", "fail", "do-not-leak-this"},
	})
	_, err = failStore.Email(t.Context())
	if err == nil {
		t.Fatal("failing command returned nil error")
	}
	if strings.Contains(err.Error(), "do-not-leak-this") {
		t.Fatalf("error leaked command stdout: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := store.Email(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx err = %v, want context.Canceled", err)
	}
}

func TestSecretsHelperProcess(_ *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	args := os.Args
	for i, a := range args {
		if a == "--" && i+2 < len(args) {
			mode := args[i+1]
			payload := args[i+2]
			fmt.Fprint(os.Stdout, payload)
			if mode == "fail" {
				os.Exit(2)
			}
			os.Exit(0)
		}
	}
	os.Exit(1)
}
