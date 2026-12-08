// Package totp implements RFC 6238 Time-Based One-Time Password generation.
package totp

import (
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pquerna/otp"
	otptotp "github.com/pquerna/otp/totp"
)

// Algorithm identifies the HMAC hash algorithm used for TOTP generation.
type Algorithm string

const (
	// AlgorithmSHA1 uses HMAC-SHA1 (default per RFC 6238).
	AlgorithmSHA1 Algorithm = "SHA1"
	// AlgorithmSHA256 uses HMAC-SHA256.
	AlgorithmSHA256 Algorithm = "SHA256"
	// AlgorithmSHA512 uses HMAC-SHA512.
	AlgorithmSHA512 Algorithm = "SHA512"
)

const (
	defaultDigits    = 6
	defaultPeriod    = 30 * time.Second
	defaultAlgorithm = AlgorithmSHA1
)

var (
	// ErrInvalidSeed indicates that a base32 seed or raw secret is empty or malformed.
	ErrInvalidSeed = errors.New("totp: invalid seed")
	// ErrInvalidOptions indicates that TOTP options or timestamp are invalid.
	ErrInvalidOptions = errors.New("totp: invalid options")
)

// Options configures TOTP code generation parameters.
// Zero-value fields default to 6 digits, a 30-second period, and AlgorithmSHA1.
type Options struct {
	Digits    int
	Period    time.Duration
	Algorithm Algorithm
}

// Generate returns a 6-digit SHA1 TOTP code with a 30-second period for the given base32 seed at time at.
func Generate(base32Seed string, at time.Time) (string, error) {
	return GenerateWithOptions(base32Seed, at, Options{})
}

// GenerateWithOptions returns a TOTP code for the given base32 seed, time, and options.
func GenerateWithOptions(base32Seed string, at time.Time, opts Options) (string, error) {
	secret, err := decodeBase32Seed(base32Seed)
	if err != nil {
		return "", err
	}
	return GenerateRaw(secret, at, opts)
}

// GenerateRaw computes a TOTP code from raw secret bytes at time at using opts.
func GenerateRaw(secret []byte, at time.Time, opts Options) (string, error) {
	if len(secret) == 0 {
		return "", ErrInvalidSeed
	}

	normalized, otpAlg, err := normalizeOptions(opts)
	if err != nil {
		return "", err
	}

	if at.Unix() < 0 {
		return "", fmt.Errorf("%w: negative unix timestamp", ErrInvalidOptions)
	}

	step := int64(normalized.Period / time.Second)
	if step <= 0 {
		return "", fmt.Errorf("%w: period must be at least 1s", ErrInvalidOptions)
	}

	encodedSecret := base32.StdEncoding.EncodeToString(secret)
	code, err := otptotp.GenerateCodeCustom(encodedSecret, at, otptotp.ValidateOpts{
		Period:    uint(step),
		Digits:    otp.Digits(normalized.Digits),
		Algorithm: otpAlg,
	})
	if err != nil {
		return "", fmt.Errorf("totp: generate code: %w", err)
	}

	return code, nil
}

func decodeBase32Seed(raw string) ([]byte, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ToUpper(cleaned)

	if cleaned == "" {
		return nil, ErrInvalidSeed
	}

	if rem := len(cleaned) % 8; rem != 0 {
		cleaned += strings.Repeat("=", 8-rem)
	}

	secret, err := base32.StdEncoding.DecodeString(cleaned)
	if err != nil || len(secret) == 0 {
		return nil, fmt.Errorf("%w: invalid base32 encoding", ErrInvalidSeed)
	}

	return secret, nil
}

func normalizeOptions(opts Options) (Options, otp.Algorithm, error) {
	if opts.Digits == 0 {
		opts.Digits = defaultDigits
	}
	if opts.Period == 0 {
		opts.Period = defaultPeriod
	}
	if opts.Algorithm == "" {
		opts.Algorithm = defaultAlgorithm
	}

	if opts.Digits < 6 || opts.Digits > 8 {
		return Options{}, 0, fmt.Errorf("%w: digits must be between 6 and 8", ErrInvalidOptions)
	}
	if opts.Period < time.Second {
		return Options{}, 0, fmt.Errorf("%w: period must be at least 1s", ErrInvalidOptions)
	}

	otpAlg, err := toOTPAlgorithm(opts.Algorithm)
	if err != nil {
		return Options{}, 0, err
	}

	return opts, otpAlg, nil
}

func toOTPAlgorithm(alg Algorithm) (otp.Algorithm, error) {
	switch alg {
	case AlgorithmSHA1:
		return otp.AlgorithmSHA1, nil
	case AlgorithmSHA256:
		return otp.AlgorithmSHA256, nil
	case AlgorithmSHA512:
		return otp.AlgorithmSHA512, nil
	default:
		return 0, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidOptions, alg)
	}
}
