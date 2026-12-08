// Package redact provides thread-safe secret scrubbing for strings, errors,
// HTTP headers, and structured slog logs.
package redact

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

const redactedPlaceholder = "[REDACTED]"

// headerPattern matches HTTP header names Set-Cookie, Cookie, and Authorization
// (case-insensitive) at the start of input or after a non-word/non-hyphen
// character, preserving the header name and colon while matching the rest of
// the line as its value.
var headerPattern = regexp.MustCompile(`(?i)(^|[^\w-])((?:set-cookie|cookie|authorization):)[ \t]*[^\r\n]*`)

// Scrubber redacts registered secrets and sensitive HTTP headers from text,
// errors, and slog records. It is safe for concurrent use.
type Scrubber struct {
	mu       sync.RWMutex
	seen     map[string]struct{}
	patterns []string
	replacer *strings.Replacer
}

// NewScrubber returns a new initialized Scrubber.
func NewScrubber() *Scrubber {
	return &Scrubber{
		seen: make(map[string]struct{}),
	}
}

// Add registers secret values to be redacted. Strings whose trimmed length is
// less than 4 characters are ignored to avoid false positives on short tokens
// while still covering 6-digit TOTP codes, passwords, seeds, and cookies.
// Each accepted value is registered in raw form as well as url.QueryEscape and
// url.PathEscape forms when non-empty and distinct.
func (s *Scrubber) Add(values ...string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	changed := false
	for _, v := range values {
		if len(strings.TrimSpace(v)) < 4 {
			continue
		}
		candidates := []string{
			v,
			url.QueryEscape(v),
			url.PathEscape(v),
		}
		for _, c := range candidates {
			if c == "" {
				continue
			}
			if _, exists := s.seen[c]; exists {
				continue
			}
			s.seen[c] = struct{}{}
			s.patterns = append(s.patterns, c)
			changed = true
		}
	}

	if !changed {
		return
	}

	// Sort longest-first so longer patterns match before shorter substrings.
	slices.SortFunc(s.patterns, func(a, b string) int {
		if len(a) != len(b) {
			if len(a) > len(b) {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})

	pairs := make([]string, 0, len(s.patterns)*2)
	for _, p := range s.patterns {
		pairs = append(pairs, p, redactedPlaceholder)
	}
	s.replacer = strings.NewReplacer(pairs...)
}

// Scrub replaces all registered secrets (longest-first) and Set-Cookie,
// Cookie, and Authorization header values with "[REDACTED]".
func (s *Scrubber) Scrub(in string) string {
	if in == "" {
		return ""
	}

	out := headerPattern.ReplaceAllString(in, "${1}${2} "+redactedPlaceholder)

	if s == nil {
		return out
	}

	s.mu.RLock()
	replacer := s.replacer
	s.mu.RUnlock()

	if replacer != nil {
		out = replacer.Replace(out)
	}
	return out
}

// ScrubError wraps err so that Error() returns scrubbed text while Unwrap()
// preserves the underlying error chain for errors.Is and errors.As.
// If err is nil, ScrubError returns nil.
func (s *Scrubber) ScrubError(err error) error {
	if err == nil {
		return nil
	}
	return &scrubbedError{
		err:      err,
		scrubber: s,
	}
}

type scrubbedError struct {
	err      error
	scrubber *Scrubber
}

func (e *scrubbedError) Error() string {
	return e.scrubber.Scrub(e.err.Error())
}

func (e *scrubbedError) Unwrap() error {
	return e.err
}

// Handler is an slog.Handler wrapper that scrubs log messages, errors, and
// attributes before delegating to the underlying handler.
type Handler struct {
	next     slog.Handler
	scrubber *Scrubber
}

// NewSlogHandler returns a new Handler that scrubs records using scrubber
// before passing them to next.
func NewSlogHandler(next slog.Handler, scrubber *Scrubber) *Handler {
	return &Handler{
		next:     next,
		scrubber: scrubber,
	}
}

// Enabled reports whether the underlying handler handles records at level.
func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

// Handle scrubs the record message and all attributes before passing the record
// to the underlying handler.
func (h *Handler) Handle(ctx context.Context, rec slog.Record) error {
	cloned := slog.NewRecord(rec.Time, rec.Level, h.scrubString(rec.Message), rec.PC)
	if rec.NumAttrs() > 0 {
		attrs := make([]slog.Attr, 0, rec.NumAttrs())
		rec.Attrs(func(a slog.Attr) bool {
			attrs = append(attrs, h.scrubAttr(a))
			return true
		})
		cloned.AddAttrs(attrs...)
	}
	return h.next.Handle(ctx, cloned)
}

// WithAttrs returns a new Handler whose attributes have been scrubbed.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	scrubbed := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		scrubbed[i] = h.scrubAttr(a)
	}
	return &Handler{
		next:     h.next.WithAttrs(scrubbed),
		scrubber: h.scrubber,
	}
}

// WithGroup returns a new Handler with the given group name.
func (h *Handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &Handler{
		next:     h.next.WithGroup(h.scrubString(name)),
		scrubber: h.scrubber,
	}
}

func (h *Handler) scrubString(in string) string {
	return h.scrubber.Scrub(in)
}

func (h *Handler) scrubAttr(a slog.Attr) slog.Attr {
	if a.Equal(slog.Attr{}) {
		return a
	}
	return slog.Attr{
		Key:   h.scrubString(a.Key),
		Value: h.scrubValue(a.Value),
	}
}

func (h *Handler) scrubValue(v slog.Value) slog.Value {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return slog.StringValue(h.scrubString(v.String()))
	case slog.KindGroup:
		attrs := v.Group()
		scrubbed := make([]slog.Attr, len(attrs))
		for i, a := range attrs {
			scrubbed[i] = h.scrubAttr(a)
		}
		return slog.GroupValue(scrubbed...)
	case slog.KindAny:
		anyVal := v.Any()
		if anyVal == nil {
			return v
		}
		switch typed := anyVal.(type) {
		case error:
			return slog.AnyValue(h.scrubber.ScrubError(typed))
		case fmt.Stringer:
			return slog.StringValue(h.scrubString(typed.String()))
		case []byte:
			return slog.StringValue(h.scrubString(string(typed)))
		default:
			return slog.StringValue(h.scrubString(fmt.Sprint(anyVal)))
		}
	default:
		return v
	}
}
