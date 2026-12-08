package redact

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type testStringer struct {
	val string
}

func (s testStringer) String() string {
	return s.val
}

type testLogValuer struct {
	val string
}

func (v testLogValuer) LogValue() slog.Value {
	return slog.StringValue(v.val)
}

type customSentinelError struct {
	code int
	msg  string
}

func (e *customSentinelError) Error() string {
	return e.msg
}

func TestScrubberRawAndURLEncoded(t *testing.T) {
	t.Parallel()

	s := NewScrubber()
	secret := "p@ss/w+rd 123=abc"
	totpCode := "482913"
	s.Add(secret, totpCode)

	queryEsc := url.QueryEscape(secret)
	pathEsc := url.PathEscape(secret)

	input := fmt.Sprintf("raw=%s&q=%s&p=%s&otp=%s", secret, queryEsc, pathEsc, totpCode)
	got := s.Scrub(input)

	want := "raw=[REDACTED]&q=[REDACTED]&p=[REDACTED]&otp=[REDACTED]"
	if got != want {
		t.Fatalf("Scrub() = %q, want %q", got, want)
	}
}

func TestScrubberIgnoresShortAndDeduplicatesLongestFirst(t *testing.T) {
	t.Parallel()

	s := NewScrubber()
	s.Add("", "   ", "abc", " a ")
	s.Add("pass", "password1234", "pass")

	got := s.Scrub("keep abc and password1234 and pass")
	want := "keep abc and [REDACTED] and [REDACTED]"
	if got != want {
		t.Fatalf("Scrub() = %q, want %q", got, want)
	}
}

func TestScrubberHeaders(t *testing.T) {
	t.Parallel()

	s := NewScrubber()
	in := strings.Join([]string{
		"Set-Cookie: session=secretval; HttpOnly; Secure",
		"set-cookie:other=val",
		"Cookie: a=1; b=2",
		"Authorization: Bearer tok_12345",
		"authorization: Basic dXNlcjpwYXNz",
		"X-Custom-Cookie: keep-me",
		"request failed with Authorization: Bearer inline_tok",
	}, "\r\n")

	got := s.Scrub(in)
	want := strings.Join([]string{
		"Set-Cookie: [REDACTED]",
		"set-cookie: [REDACTED]",
		"Cookie: [REDACTED]",
		"Authorization: [REDACTED]",
		"authorization: [REDACTED]",
		"X-Custom-Cookie: keep-me",
		"request failed with Authorization: [REDACTED]",
	}, "\r\n")

	if got != want {
		t.Fatalf("Scrub() headers mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestScrubError(t *testing.T) {
	t.Parallel()

	s := NewScrubber()
	if got := s.ScrubError(nil); got != nil {
		t.Fatalf("ScrubError(nil) = %v, want nil", got)
	}

	sentinel := errors.New("upstream rejected")
	custom := &customSentinelError{
		code: 401,
		msg:  "auth failed with secret_token_xyz and Authorization: Bearer tok999",
	}
	wrapped := fmt.Errorf("%w: %w", sentinel, custom)

	scrubbed := s.ScrubError(wrapped)
	s.Add("secret_token_xyz")

	if !errors.Is(scrubbed, sentinel) {
		t.Fatal("errors.Is(scrubbed, sentinel) = false, want true")
	}

	var target *customSentinelError
	if !errors.As(scrubbed, &target) {
		t.Fatal("errors.As(scrubbed, &target) = false, want true")
	}
	if target.code != 401 {
		t.Fatalf("target.code = %d, want 401", target.code)
	}

	errText := scrubbed.Error()
	if strings.Contains(errText, "secret_token_xyz") || strings.Contains(errText, "tok999") {
		t.Fatalf("scrubbed.Error() leaked sensitive content: %q", errText)
	}
	if !strings.Contains(errText, "[REDACTED]") {
		t.Fatalf("scrubbed.Error() missing [REDACTED]: %q", errText)
	}
}

type captureHandler struct {
	records []slog.Record
}

func (c *captureHandler) Enabled(_ context.Context, _ slog.Level) bool {
	return true
}

func (c *captureHandler) Handle(_ context.Context, r slog.Record) error {
	c.records = append(c.records, r)
	return nil
}

func (c *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler {
	return c
}

func (c *captureHandler) WithGroup(_ string) slog.Handler {
	return c
}

func TestSlogHandler(t *testing.T) {
	t.Parallel()

	s := NewScrubber()
	secret := "my-super-secret-value"
	totp := "654321"
	s.Add(secret, totp)

	var buf bytes.Buffer
	jsonHandler := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	h := NewSlogHandler(jsonHandler, s)
	logger := slog.New(h).
		With(
			slog.String("with_attr", "prefix-"+secret),
			slog.Any("with_err", fmt.Errorf("cookie Cookie: session=%s", secret)),
		).
		WithGroup("req").
		With(slog.String("header", "Authorization: Bearer "+secret))

	sentinel := errors.New("boom")
	logger.Info(
		"login failed for code "+totp,
		slog.String("raw", secret),
		slog.Any("err", fmt.Errorf("%w: token=%s", sentinel, secret)),
		slog.Any("stringer", testStringer{val: "str-" + secret}),
		slog.Any("valuer", testLogValuer{val: "val-" + totp}),
		slog.Any("bytes", []byte("Set-Cookie: sid="+secret)),
		slog.Any("struct_any", struct{ Val string }{Val: secret}),
		slog.Group("nested",
			slog.String("inner", secret),
			slog.Group("deeper",
				slog.String("otp", totp),
				slog.Any("inner_err", fmt.Errorf("failed: %s", secret)),
			),
		),
	)

	out := buf.String()
	for _, forbidden := range []string{secret, totp, "session=", "Bearer "} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("log output leaked %q: %s", forbidden, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("log output did not contain [REDACTED]: %s", out)
	}

	// Verify that error attributes wrapped by the handler preserve errors.Is.
	capH := &captureHandler{}
	capLogger := slog.New(NewSlogHandler(capH, s))
	capLogger.Error("err check", slog.Any("err", fmt.Errorf("%w: %s", sentinel, secret)))
	if len(capH.records) != 1 {
		t.Fatalf("captured %d records, want 1", len(capH.records))
	}
	var foundErr error
	capH.records[0].Attrs(func(a slog.Attr) bool {
		if a.Key == "err" {
			foundErr, _ = a.Value.Any().(error)
			return false
		}
		return true
	})
	if foundErr == nil || !errors.Is(foundErr, sentinel) {
		t.Fatalf("captured error did not preserve sentinel: %v", foundErr)
	}
	if strings.Contains(foundErr.Error(), secret) {
		t.Fatalf("captured error text leaked secret: %q", foundErr.Error())
	}
}

func TestScrubberConcurrency(t *testing.T) {
	t.Parallel()

	s := NewScrubber()
	s.Add("initial-secret-value")

	const workers = 16
	const iters = 100

	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				sec := fmt.Sprintf("worker-%02d-secret-%03d", id, i)
				s.Add(sec)
				scrubbed := s.Scrub("payload " + sec + " Authorization: Bearer abc")
				if strings.Contains(scrubbed, sec) || strings.Contains(scrubbed, "Bearer abc") {
					t.Errorf("concurrent Scrub leaked secret")
					return
				}
			}
		}(w)
	}
	wg.Wait()
}
