// Package secrets provides lazy secret retrieval backends for MoneyForward
// credentials (environment variables, permission-checked files, and commands).
package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

var (
	// ErrSecretNotFound indicates that a requested secret is missing or empty.
	ErrSecretNotFound = errors.New("secret not found")
	// ErrInsecurePermissions indicates that a secret file is accessible by group or others.
	ErrInsecurePermissions = errors.New("insecure file permissions")
)

// Store retrieves MoneyForward authentication credentials lazily per call.
type Store interface {
	Email(ctx context.Context) (string, error)
	Password(ctx context.Context) (string, error)
	TOTPSeed(ctx context.Context) (string, error)
}

// EnvStore reads credentials lazily from environment variables.
type EnvStore struct {
	prefix string
}

var _ Store = (*EnvStore)(nil)

// NewEnvStore returns an EnvStore reading <prefix>EMAIL, <prefix>PASSWORD,
// and <prefix>TOTP_SEED. If prefix is empty, "MF_" is used.
func NewEnvStore(prefix string) *EnvStore {
	if prefix == "" {
		prefix = "MF_"
	}
	return &EnvStore{prefix: prefix}
}

// Email returns the MoneyForward login email from the environment.
func (s *EnvStore) Email(ctx context.Context) (string, error) {
	return s.lookupTrimmed(ctx, "EMAIL")
}

// Password returns the MoneyForward login password from the environment.
func (s *EnvStore) Password(ctx context.Context) (string, error) {
	return s.lookupExact(ctx, "PASSWORD")
}

// TOTPSeed returns the Base32 TOTP seed from the environment.
func (s *EnvStore) TOTPSeed(ctx context.Context) (string, error) {
	return s.lookupTrimmed(ctx, "TOTP_SEED")
}

func (s *EnvStore) lookupTrimmed(ctx context.Context, suffix string) (string, error) {
	raw, err := s.lookupExact(ctx, suffix)
	if err != nil {
		return "", err
	}
	val := strings.TrimSpace(raw)
	if val == "" {
		return "", fmt.Errorf("%s%s: %w", s.prefix, suffix, ErrSecretNotFound)
	}
	return val, nil
}

func (s *EnvStore) lookupExact(ctx context.Context, suffix string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	name := s.prefix + suffix
	raw, ok := os.LookupEnv(name)
	if !ok || raw == "" {
		return "", fmt.Errorf("%s: %w", name, ErrSecretNotFound)
	}
	return raw, nil
}

// FileStore reads credentials lazily from permission-checked regular files
// inside a directory.
type FileStore struct {
	dir string
}

var _ Store = (*FileStore)(nil)

// NewFileStore returns a FileStore reading email, password, and totp_seed
// files from dir.
func NewFileStore(dir string) *FileStore {
	return &FileStore{dir: dir}
}

// Email returns the MoneyForward login email from <dir>/email.
func (s *FileStore) Email(ctx context.Context) (string, error) {
	return s.readFile(ctx, "email")
}

// Password returns the MoneyForward login password from <dir>/password.
func (s *FileStore) Password(ctx context.Context) (string, error) {
	return s.readFile(ctx, "password")
}

// TOTPSeed returns the Base32 TOTP seed from <dir>/totp_seed.
func (s *FileStore) TOTPSeed(ctx context.Context) (string, error) {
	return s.readFile(ctx, "totp_seed")
}

func (s *FileStore) readFile(ctx context.Context, name string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.dir == "" {
		return "", fmt.Errorf("secret %s: %w", name, ErrSecretNotFound)
	}

	path := filepath.Join(s.dir, name)
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("secret %s: %w", name, ErrSecretNotFound)
		}
		return "", fmt.Errorf("stat secret %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("secret %s: not a regular file", name)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("secret %s (%04o): %w", name, info.Mode().Perm(), ErrInsecurePermissions)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secret %s: %w", name, err)
	}
	val := strings.TrimRight(string(data), "\r\n")
	if val == "" {
		return "", fmt.Errorf("secret %s: %w", name, ErrSecretNotFound)
	}
	return val, nil
}

// CommandSpec configures argv slices (without a shell) for each credential.
type CommandSpec struct {
	Email    []string
	Password []string
	TOTPSeed []string
}

// CommandStore retrieves credentials lazily by executing configured commands
// directly without a shell.
type CommandStore struct {
	spec CommandSpec
}

var _ Store = (*CommandStore)(nil)

// NewCommandStore returns a CommandStore using copies of the commands in spec.
func NewCommandStore(spec CommandSpec) *CommandStore {
	return &CommandStore{
		spec: CommandSpec{
			Email:    slices.Clone(spec.Email),
			Password: slices.Clone(spec.Password),
			TOTPSeed: slices.Clone(spec.TOTPSeed),
		},
	}
}

// Email executes the configured email command and returns its trimmed stdout.
func (s *CommandStore) Email(ctx context.Context) (string, error) {
	return s.execCommand(ctx, "email", s.spec.Email)
}

// Password executes the configured password command and returns its trimmed stdout.
func (s *CommandStore) Password(ctx context.Context) (string, error) {
	return s.execCommand(ctx, "password", s.spec.Password)
}

// TOTPSeed executes the configured TOTP seed command and returns its trimmed stdout.
func (s *CommandStore) TOTPSeed(ctx context.Context) (string, error) {
	return s.execCommand(ctx, "totp_seed", s.spec.TOTPSeed)
}

func (s *CommandStore) execCommand(ctx context.Context, name string, cmd []string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(cmd) == 0 || cmd[0] == "" {
		return "", fmt.Errorf("secret %s: %w", name, ErrSecretNotFound)
	}

	//nolint:gosec // G204: user-configured secret provider command without shell
	out, err := exec.CommandContext(ctx, cmd[0], cmd[1:]...).Output()
	if err != nil {
		return "", fmt.Errorf("secret %s command: %w", name, err)
	}

	val := strings.TrimRight(string(out), "\r\n")
	if val == "" {
		return "", fmt.Errorf("secret %s: %w", name, ErrSecretNotFound)
	}
	return val, nil
}
