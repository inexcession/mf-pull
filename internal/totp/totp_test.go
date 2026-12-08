package totp_test

import (
	"encoding/base32"
	"errors"
	"testing"
	"time"

	"mf-pull/internal/totp"
)

func TestGenerateRawRFC6238Vectors(t *testing.T) {
	sha1Secret := []byte("12345678901234567890")
	sha256Secret := []byte("12345678901234567890123456789012")
	sha512Secret := []byte("1234567890123456789012345678901234567890123456789012345678901234")

	tests := []struct {
		name   string
		secret []byte
		unix   int64
		alg    totp.Algorithm
		want   string
	}{
		// t = 59
		{name: "SHA1 t=59", secret: sha1Secret, unix: 59, alg: totp.AlgorithmSHA1, want: "94287082"},
		{name: "SHA256 t=59", secret: sha256Secret, unix: 59, alg: totp.AlgorithmSHA256, want: "46119246"},
		{name: "SHA512 t=59", secret: sha512Secret, unix: 59, alg: totp.AlgorithmSHA512, want: "90693936"},
		// t = 1111111109
		{name: "SHA1 t=1111111109", secret: sha1Secret, unix: 1111111109, alg: totp.AlgorithmSHA1, want: "07081804"},
		{name: "SHA256 t=1111111109", secret: sha256Secret, unix: 1111111109, alg: totp.AlgorithmSHA256, want: "68084774"},
		{name: "SHA512 t=1111111109", secret: sha512Secret, unix: 1111111109, alg: totp.AlgorithmSHA512, want: "25091201"},
		// t = 1111111111
		{name: "SHA1 t=1111111111", secret: sha1Secret, unix: 1111111111, alg: totp.AlgorithmSHA1, want: "14050471"},
		{name: "SHA256 t=1111111111", secret: sha256Secret, unix: 1111111111, alg: totp.AlgorithmSHA256, want: "67062674"},
		{name: "SHA512 t=1111111111", secret: sha512Secret, unix: 1111111111, alg: totp.AlgorithmSHA512, want: "99943326"},
		// t = 1234567890
		{name: "SHA1 t=1234567890", secret: sha1Secret, unix: 1234567890, alg: totp.AlgorithmSHA1, want: "89005924"},
		{name: "SHA256 t=1234567890", secret: sha256Secret, unix: 1234567890, alg: totp.AlgorithmSHA256, want: "91819424"},
		{name: "SHA512 t=1234567890", secret: sha512Secret, unix: 1234567890, alg: totp.AlgorithmSHA512, want: "93441116"},
		// t = 2000000000
		{name: "SHA1 t=2000000000", secret: sha1Secret, unix: 2000000000, alg: totp.AlgorithmSHA1, want: "69279037"},
		{name: "SHA256 t=2000000000", secret: sha256Secret, unix: 2000000000, alg: totp.AlgorithmSHA256, want: "90698825"},
		{name: "SHA512 t=2000000000", secret: sha512Secret, unix: 2000000000, alg: totp.AlgorithmSHA512, want: "38618901"},
		// t = 20000000000
		{name: "SHA1 t=20000000000", secret: sha1Secret, unix: 20000000000, alg: totp.AlgorithmSHA1, want: "65353130"},
		{name: "SHA256 t=20000000000", secret: sha256Secret, unix: 20000000000, alg: totp.AlgorithmSHA256, want: "77737706"},
		{name: "SHA512 t=20000000000", secret: sha512Secret, unix: 20000000000, alg: totp.AlgorithmSHA512, want: "47863826"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := totp.Options{
				Digits:    8,
				Period:    30 * time.Second,
				Algorithm: tc.alg,
			}
			got, err := totp.GenerateRaw(tc.secret, time.Unix(tc.unix, 0).UTC(), opts)
			if err != nil {
				t.Fatalf("GenerateRaw() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("GenerateRaw() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGenerate6DigitSHA1AndBoundary(t *testing.T) {
	seed := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))

	tests := []struct {
		name string
		unix int64
		want string
	}{
		{name: "t=59", unix: 59, want: "287082"},
		{name: "t=1111111109", unix: 1111111109, want: "081804"},
		{name: "t=1111111111", unix: 1111111111, want: "050471"},
		{name: "t=1234567890", unix: 1234567890, want: "005924"},
		{name: "t=2000000000", unix: 2000000000, want: "279037"},
		{name: "t=20000000000", unix: 20000000000, want: "353130"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := totp.Generate(seed, time.Unix(tc.unix, 0).UTC())
			if err != nil {
				t.Fatalf("Generate() unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("Generate() = %q, want %q", got, tc.want)
			}
		})
	}

	// Verify 30-second window boundary crossing between t=59 (counter=1) and t=60 (counter=2).
	code59, err := totp.Generate(seed, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("Generate(59) unexpected error: %v", err)
	}
	code60, err := totp.Generate(seed, time.Unix(60, 0).UTC())
	if err != nil {
		t.Fatalf("Generate(60) unexpected error: %v", err)
	}
	if code59 == code60 {
		t.Fatalf("expected different codes across 30s boundary, both returned %q", code59)
	}
}

func TestBase32Normalization(t *testing.T) {
	// "Hello!" -> base32 "JBSWY3DPEE======"; unpadded is "JBSWY3DPEE" (len 10, 10%8 != 0)
	rawSecret := []byte("Hello!")
	at := time.Unix(1234567890, 0).UTC()
	want, err := totp.GenerateRaw(rawSecret, at, totp.Options{})
	if err != nil {
		t.Fatalf("GenerateRaw() unexpected error: %v", err)
	}

	seeds := []struct {
		name string
		seed string
	}{
		{name: "canonical", seed: "JBSWY3DPEE======"},
		{name: "unpadded", seed: "JBSWY3DPEE"},
		{name: "lowercase", seed: "jbswy3dpee"},
		{name: "spaces and dashes", seed: "  jbsw-y3dp ee  "},
		{name: "leading and trailing newlines", seed: "\n\tJBSW Y3DP-EE\n"},
	}

	for _, tc := range seeds {
		t.Run(tc.name, func(t *testing.T) {
			got, genErr := totp.Generate(tc.seed, at)
			if genErr != nil {
				t.Fatalf("Generate(%s) unexpected error: %v", tc.name, genErr)
			}
			if got != want {
				t.Fatalf("Generate(%s) = %q, want %q", tc.name, got, want)
			}
		})
	}
}

func TestGenerateWithOptionsDefaultsAnd7Digits(t *testing.T) {
	seed := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	at := time.Unix(1234567890, 0).UTC()

	// Zero-value Options matches Generate defaults.
	gotDefault, err := totp.GenerateWithOptions(seed, at, totp.Options{})
	if err != nil {
		t.Fatalf("GenerateWithOptions(zero) unexpected error: %v", err)
	}
	if gotDefault != "005924" {
		t.Fatalf("GenerateWithOptions(zero) = %q, want %q", gotDefault, "005924")
	}

	// 7 digits returns last 7 digits of the 8-digit vector ("89005924" -> "9005924").
	got7, err := totp.GenerateWithOptions(seed, at, totp.Options{Digits: 7})
	if err != nil {
		t.Fatalf("GenerateWithOptions(7 digits) unexpected error: %v", err)
	}
	if got7 != "9005924" {
		t.Fatalf("GenerateWithOptions(7 digits) = %q, want %q", got7, "9005924")
	}

	// Custom period (60s at t=60 has counter=1, matching 30s at t=59).
	got60s, err := totp.GenerateWithOptions(seed, time.Unix(60, 0).UTC(), totp.Options{
		Digits: 8,
		Period: 60 * time.Second,
	})
	if err != nil {
		t.Fatalf("GenerateWithOptions(60s) unexpected error: %v", err)
	}
	if got60s != "94287082" {
		t.Fatalf("GenerateWithOptions(60s) = %q, want %q", got60s, "94287082")
	}
}

func TestInvalidInputs(t *testing.T) {
	validSeed := "JBSWY3DPEHPK3PXP"
	validTime := time.Unix(1234567890, 0).UTC()

	t.Run("invalid seeds", func(t *testing.T) {
		badSeeds := []string{
			"",
			"   ---  ",
			"!!!invalid!!!",
			"========",
			"A",   // invalid base32 length (cannot decode to whole bytes)
			"A=B", // invalid padding placement
		}
		for i, seed := range badSeeds {
			if _, err := totp.Generate(seed, validTime); !errors.Is(err, totp.ErrInvalidSeed) {
				t.Fatalf("badSeeds[%d]: error = %v, want ErrInvalidSeed", i, err)
			}
		}

		if _, err := totp.GenerateRaw(nil, validTime, totp.Options{}); !errors.Is(err, totp.ErrInvalidSeed) {
			t.Fatalf("GenerateRaw(nil) error = %v, want ErrInvalidSeed", err)
		}
		if _, err := totp.GenerateRaw([]byte{}, validTime, totp.Options{}); !errors.Is(err, totp.ErrInvalidSeed) {
			t.Fatalf("GenerateRaw(empty) error = %v, want ErrInvalidSeed", err)
		}
	})

	t.Run("invalid options", func(t *testing.T) {
		badOpts := []totp.Options{
			{Digits: 5},
			{Digits: 9},
			{Digits: -1},
			{Period: -30 * time.Second},
			{Period: 500 * time.Millisecond},
			{Algorithm: totp.Algorithm("MD5")},
		}
		for _, opts := range badOpts {
			if _, err := totp.GenerateWithOptions(validSeed, validTime, opts); !errors.Is(err, totp.ErrInvalidOptions) {
				t.Fatalf("GenerateWithOptions(%+v) error = %v, want ErrInvalidOptions", opts, err)
			}
		}

		if _, err := totp.GenerateWithOptions(validSeed, time.Unix(-1, 0).UTC(), totp.Options{}); !errors.Is(err, totp.ErrInvalidOptions) {
			t.Fatalf("GenerateWithOptions(negative time) error = %v, want ErrInvalidOptions", err)
		}
	})
}
