// Package mfclient implements an HTTP client for Money Forward session checks,
// authentication (password + TOTP), cookie tracking, and bulk refresh requests.
package mfclient

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"mf-pull/internal/clock"
	"mf-pull/internal/redact"
	"mf-pull/internal/state"

	"golang.org/x/net/publicsuffix"
)

const (
	defaultHTTPTimeout   = 30 * time.Second
	maxRedirects         = 10
	maxResponseBodyBytes = 2 << 20 // 2 MiB
)

type ctxKeyInSignIn struct{}

type ctxKeyInRefresh struct{}

var errDisallowedOrigin = errors.New("destination outside configured origins")

// Endpoints configures the URLs and paths used by Client.
type Endpoints struct {
	BaseURL            string
	IDBaseURL          string
	VerifyPath         string
	SignInPath         string
	PasswordSubmitPath string
	TOTPSubmitPath     string
	RefreshPath        string
}

// DefaultEndpoints returns the default production Money Forward endpoints.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		BaseURL:            "https://moneyforward.com",
		IDBaseURL:          "https://id.moneyforward.com",
		VerifyPath:         "/accounts",
		SignInPath:         "/sign_in",
		PasswordSubmitPath: "/sign_in/password",
		TOTPSubmitPath:     "/sign_in/totp",
		RefreshPath:        "/faggregation_queue2",
	}
}

// Config configures a new Client.
type Config struct {
	Endpoints      Endpoints
	HTTPClient     *http.Client
	Clock          clock.Clock
	Scrubber       *redact.Scrubber
	Logger         *slog.Logger
	InitialCookies []state.StoredCookie
}

// Client interacts with Money Forward web endpoints with cookie persistence
// and secret scrubbing.
type Client struct {
	endpoints  Endpoints
	baseURL    *url.URL
	idURL      *url.URL
	httpClient *http.Client
	jar        *trackedJar
	clock      clock.Clock
	scrubber   *redact.Scrubber
	logger     *slog.Logger

	csrfMu    sync.RWMutex
	csrfToken string
}

// New constructs a validated Client from cfg.
func New(cfg Config) (*Client, error) {
	ep, baseURL, idURL, err := normalizeEndpoints(cfg.Endpoints)
	if err != nil {
		return nil, err
	}

	clk := cfg.Clock
	if clk == nil {
		clk = clock.SystemClock{}
	}

	scrubber := cfg.Scrubber
	if scrubber == nil {
		scrubber = redact.NewScrubber()
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	jar, err := newTrackedJar(baseURL, cfg.InitialCookies, clk, scrubber)
	if err != nil {
		return nil, err
	}

	var httpClient *http.Client
	if cfg.HTTPClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	} else {
		cp := *cfg.HTTPClient
		httpClient = &cp
	}

	c := &Client{
		endpoints:  ep,
		baseURL:    baseURL,
		idURL:      idURL,
		httpClient: httpClient,
		jar:        jar,
		clock:      clk,
		scrubber:   scrubber,
		logger:     logger,
	}

	httpClient.Jar = jar
	httpClient.CheckRedirect = c.checkRedirect

	return c, nil
}

// ExportCookies returns a deterministically sorted slice of active cookies
// currently held by the client, filtering out expired entries.
func (c *Client) ExportCookies() []state.StoredCookie {
	return c.jar.export()
}

// ResetCookies replaces the client's cookie jar with a fresh jar initialized
// from cookies and clears any cached CSRF token.
func (c *Client) ResetCookies(cookies []state.StoredCookie) error {
	jar, err := newTrackedJar(c.baseURL, cookies, c.clock, c.scrubber)
	if err != nil {
		return err
	}
	c.jar = jar
	c.httpClient.Jar = jar
	c.csrfMu.Lock()
	c.csrfToken = ""
	c.csrfMu.Unlock()
	return nil
}

func (c *Client) setCSRFToken(token string) {
	if token == "" {
		return
	}
	c.csrfMu.Lock()
	c.csrfToken = token
	c.csrfMu.Unlock()
}

func (c *Client) getCSRFToken() string {
	c.csrfMu.RLock()
	defer c.csrfMu.RUnlock()
	return c.csrfToken
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if inRefreshRequest(req.Context()) {
		return http.ErrUseLastResponse
	}
	if !c.isAllowedOrigin(req.URL) {
		target := ""
		if req.URL != nil {
			target = req.URL.Redacted()
		}
		kind := "redirect target"
		if inSignInFlow(req.Context()) {
			kind = "sign-in redirect target"
		}
		return c.scrubber.ScrubError(fmt.Errorf("%w: %s %q", errDisallowedOrigin, kind, target))
	}
	if inSignInFlow(req.Context()) {
		return nil
	}
	if c.isSignInRedirect(req.URL) {
		return http.ErrUseLastResponse
	}
	return nil
}

func (c *Client) isSignInRedirect(u *url.URL) bool {
	if u == nil || !c.isAllowedOrigin(u) {
		return false
	}
	if c.isConfirmedSignInRedirect(u) {
		return true
	}
	if !sameOrigin(c.idURL, c.baseURL) && sameOrigin(u, c.idURL) {
		return true
	}

	lowerPath := strings.ToLower(u.Path)
	signInPath := strings.ToLower(strings.TrimRight(c.endpoints.SignInPath, "/"))
	if signInPath != "" && (lowerPath == signInPath || strings.HasPrefix(lowerPath, signInPath+"/")) {
		return true
	}
	return strings.Contains(lowerPath, "/sign_in") || strings.Contains(lowerPath, "/login")
}

func normalizedURLPath(rawPath string) string {
	cleaned := strings.ToLower(path.Clean("/" + strings.TrimSpace(rawPath)))
	return strings.TrimRight(cleaned, "/")
}

func matchesEndpointRoute(target, expected *url.URL) bool {
	if !sameOrigin(target, expected) {
		return false
	}
	expectedPath := normalizedURLPath(expected.Path)
	if expectedPath == "" {
		return false
	}
	targetPath := normalizedURLPath(target.Path)
	return targetPath == expectedPath || strings.HasPrefix(targetPath, expectedPath+"/")
}

func (c *Client) confirmedSignInRedirectTargets() []*url.URL {
	return []*url.URL{
		resolveEndpointURL(c.idURL, c.endpoints.SignInPath),
		resolveEndpointURL(c.baseURL, c.endpoints.SignInPath),
		resolveEndpointURL(c.idURL, "/oauth/authorize"),
		resolveEndpointURL(c.baseURL, "/oauth/authorize"),
	}
}

func (c *Client) confirmedAuthFormTargets() []*url.URL {
	paths := []string{
		c.endpoints.SignInPath,
		c.endpoints.PasswordSubmitPath,
		c.endpoints.TOTPSubmitPath,
		"/sign_in/email",
		"/two_factor_auth",
		"/oauth/authorize",
		"/totp",
		"/two_factor",
		"/two-factor",
	}
	targets := make([]*url.URL, 0, len(paths)*2)
	for _, p := range paths {
		targets = append(targets, resolveEndpointURL(c.idURL, p), resolveEndpointURL(c.baseURL, p))
	}
	return targets
}

func (c *Client) isConfirmedSignInRedirect(u *url.URL) bool {
	if u == nil || !c.isAllowedOrigin(u) {
		return false
	}
	for _, candidate := range c.confirmedSignInRedirectTargets() {
		if matchesEndpointRoute(u, candidate) {
			return true
		}
	}
	return false
}

func (c *Client) isConfirmedAuthFormAction(responseURL *url.URL, rawAction string) bool {
	trimmed := strings.TrimSpace(rawAction)
	if trimmed == "" {
		return false
	}
	ref, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	base := responseURL
	if base == nil {
		base = resolveEndpointURL(c.baseURL, c.endpoints.RefreshPath)
	}
	resolved := base.ResolveReference(ref)
	if !c.isAllowedOrigin(resolved) {
		return false
	}
	for _, candidate := range c.confirmedAuthFormTargets() {
		if matchesEndpointRoute(resolved, candidate) {
			return true
		}
	}
	return false
}

type httpResult struct {
	statusCode  int
	finalURL    *url.URL
	location    *url.URL
	contentType string
	body        string
}

func (c *Client) doAndRead(
	ctx context.Context,
	method string,
	targetURL string,
	headers map[string]string,
	form url.Values,
) (httpResult, error) {
	var bodyReader io.Reader
	if form != nil {
		bodyReader = strings.NewReader(form.Encode())
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return httpResult{}, c.scrubber.ScrubError(fmt.Errorf("build request: %w", err))
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, errDisallowedOrigin) {
			return httpResult{}, c.scrubber.ScrubError(err)
		}
		return httpResult{}, c.scrubber.ScrubError(fmt.Errorf("%w: %w", ErrTransportInterrupted, err))
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return httpResult{}, c.scrubber.ScrubError(fmt.Errorf("%w: read response body: %w", ErrTransportInterrupted, err))
	}

	var finalURL *url.URL
	if resp.Request != nil {
		finalURL = resp.Request.URL
	}
	var location *url.URL
	if loc, locErr := resp.Location(); locErr == nil {
		location = loc
	}

	bodyStr := string(rawBody)
	if finalURL != nil && c.isAllowedOrigin(finalURL) {
		if token := extractMetaCSRFToken(bodyStr); token != "" {
			c.setCSRFToken(token)
		}
	}

	return httpResult{
		statusCode:  resp.StatusCode,
		finalURL:    finalURL,
		location:    location,
		contentType: resp.Header.Get("Content-Type"),
		body:        bodyStr,
	}, nil
}

func withSignInFlow(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyInSignIn{}, true)
}

func inSignInFlow(ctx context.Context) bool {
	v, _ := ctx.Value(ctxKeyInSignIn{}).(bool)
	return v
}

func withRefreshRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyInRefresh{}, true)
}

func inRefreshRequest(ctx context.Context) bool {
	v, _ := ctx.Value(ctxKeyInRefresh{}).(bool)
	return v
}

func normalizeEndpoints(ep Endpoints) (Endpoints, *url.URL, *url.URL, error) {
	defaults := DefaultEndpoints()

	if ep.BaseURL != "" && ep.IDBaseURL == "" {
		ep.IDBaseURL = ep.BaseURL
	}
	if ep.BaseURL == "" {
		ep.BaseURL = defaults.BaseURL
	}
	if ep.IDBaseURL == "" {
		ep.IDBaseURL = defaults.IDBaseURL
	}
	if ep.VerifyPath == "" {
		ep.VerifyPath = defaults.VerifyPath
	}
	if ep.SignInPath == "" {
		ep.SignInPath = defaults.SignInPath
	}
	if ep.PasswordSubmitPath == "" {
		ep.PasswordSubmitPath = defaults.PasswordSubmitPath
	}
	if ep.TOTPSubmitPath == "" {
		ep.TOTPSubmitPath = defaults.TOTPSubmitPath
	}
	if ep.RefreshPath == "" {
		ep.RefreshPath = defaults.RefreshPath
	}

	baseURL, err := parseEndpointBaseURL("BaseURL", ep.BaseURL)
	if err != nil {
		return Endpoints{}, nil, nil, err
	}
	idURL, err := parseEndpointBaseURL("IDBaseURL", ep.IDBaseURL)
	if err != nil {
		return Endpoints{}, nil, nil, err
	}

	ep.BaseURL = strings.TrimRight(baseURL.String(), "/")
	ep.IDBaseURL = strings.TrimRight(idURL.String(), "/")
	return ep, baseURL, idURL, nil
}

func parseEndpointBaseURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", name, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid %s %q: must be http or https URL with host", name, raw)
	}
	return u, nil
}

func resolveEndpointURL(base *url.URL, endpointPath string) *url.URL {
	ref, err := url.Parse(endpointPath)
	if err == nil && ref.IsAbs() {
		return ref
	}
	joined := *base
	basePath := strings.TrimRight(base.Path, "/")
	if ref != nil {
		joined.Path = basePath + "/" + strings.TrimLeft(ref.Path, "/")
		joined.RawQuery = ref.RawQuery
		joined.Fragment = ref.Fragment
		return &joined
	}
	joined.Path = basePath + "/" + strings.TrimLeft(endpointPath, "/")
	return &joined
}

func joinEndpointURL(base *url.URL, endpointPath string) string {
	return resolveEndpointURL(base, endpointPath).String()
}

func resolveActionURL(base, fallbackBase *url.URL, action, fallbackPath string) (string, error) {
	trimmed := strings.TrimSpace(action)
	if trimmed == "" {
		return joinEndpointURL(fallbackBase, fallbackPath), nil
	}
	ref, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse form action %q: %w", trimmed, err)
	}
	if base != nil {
		return base.ResolveReference(ref).String(), nil
	}
	return fallbackBase.ResolveReference(ref).String(), nil
}

func effectivePort(u *url.URL) string {
	if u == nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	hostA := a.Hostname()
	hostB := b.Hostname()
	if hostA == "" || !strings.EqualFold(hostA, hostB) {
		return false
	}
	portA := effectivePort(a)
	portB := effectivePort(b)
	return portA != "" && portA == portB
}

func (c *Client) isAllowedOrigin(u *url.URL) bool {
	return sameOrigin(u, c.baseURL) || sameOrigin(u, c.idURL)
}

func (c *Client) validateSignInDestination(rawURL, purpose string) error {
	u, err := url.Parse(rawURL)
	if err == nil && c.isAllowedOrigin(u) {
		return nil
	}
	target := rawURL
	if u != nil {
		target = u.Redacted()
	}
	return c.scrubber.ScrubError(fmt.Errorf("%w: %s target %q", errDisallowedOrigin, purpose, target))
}

func isRedirectStatus(code int) bool {
	return code >= http.StatusMultipleChoices && code < http.StatusBadRequest
}

type cookieKey struct {
	domain string
	path   string
	name   string
}

type trackedJar struct {
	mu         sync.Mutex
	underlying *cookiejar.Jar
	clock      clock.Clock
	scrubber   *redact.Scrubber
	cookies    map[cookieKey]state.StoredCookie
}

func newTrackedJar(
	baseURL *url.URL,
	initial []state.StoredCookie,
	clk clock.Clock,
	scrubber *redact.Scrubber,
) (*trackedJar, error) {
	jar, err := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}

	tj := &trackedJar{
		underlying: jar,
		clock:      clk,
		scrubber:   scrubber,
		cookies:    make(map[cookieKey]state.StoredCookie, len(initial)),
	}

	now := clk.Now()
	for _, sc := range initial {
		if sc.Name == "" {
			continue
		}
		if sc.Value != "" {
			scrubber.Add(sc.Value)
		}
		if !sc.Expires.IsZero() && !sc.Expires.After(now) {
			continue
		}

		rawDomain := strings.TrimSpace(sc.Domain)
		var domain string
		var hostOnly bool
		if rawDomain == "" {
			domain = strings.ToLower(baseURL.Hostname())
			hostOnly = true
		} else {
			domain = strings.ToLower(strings.TrimPrefix(rawDomain, "."))
			hostOnly = sc.HostOnly || net.ParseIP(domain) != nil
		}
		if domain == "" {
			continue
		}

		cookiePath := sc.Path
		if cookiePath == "" || !strings.HasPrefix(cookiePath, "/") {
			cookiePath = "/"
		}

		//nolint:gosec // G124: reconstructs persisted cookie using its stored Secure, HttpOnly, and SameSite attributes
		hc := &http.Cookie{
			Name:     sc.Name,
			Value:    sc.Value,
			Path:     cookiePath,
			Secure:   sc.Secure,
			HttpOnly: sc.HttpOnly,
			SameSite: sc.SameSite,
		}
		if !hostOnly {
			hc.Domain = domain
		}
		if !sc.Expires.IsZero() && sc.Expires.After(now) {
			hc.Expires = time.Now().UTC().Add(sc.Expires.Sub(now))
		}

		scheme := baseURL.Scheme
		if sc.Secure || scheme == "" {
			scheme = "https"
		}
		tj.underlying.SetCookies(&url.URL{
			Scheme: scheme,
			Host:   urlHost(domain),
			Path:   cookiePath,
		}, []*http.Cookie{hc})

		key := cookieKey{
			domain: domain,
			path:   cookiePath,
			name:   sc.Name,
		}
		normalized := sc
		normalized.Domain = domain
		normalized.HostOnly = hostOnly
		normalized.Path = cookiePath
		tj.cookies[key] = normalized
	}

	return tj, nil
}

func (j *trackedJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()

	j.underlying.SetCookies(u, cookies)
	now := j.clock.Now()

	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		if c.Value != "" {
			j.scrubber.Add(c.Value)
		}

		keyDomain, hostOnly, ok := resolveCookieDomain(c.Domain, u)
		if !ok {
			continue
		}

		cookiePath := c.Path
		if cookiePath == "" || !strings.HasPrefix(cookiePath, "/") {
			cookiePath = defaultCookiePath(u)
		}

		key := cookieKey{
			domain: keyDomain,
			path:   cookiePath,
			name:   c.Name,
		}

		var expires time.Time
		switch {
		case c.MaxAge < 0:
			delete(j.cookies, key)
			continue
		case c.MaxAge > 0:
			expires = now.Add(time.Duration(c.MaxAge) * time.Second)
		default:
			expires = c.Expires
			if !expires.IsZero() && !expires.After(now) {
				delete(j.cookies, key)
				continue
			}
		}

		j.cookies[key] = state.StoredCookie{
			Name:     c.Name,
			Value:    c.Value,
			Path:     cookiePath,
			Domain:   keyDomain,
			HostOnly: hostOnly,
			Expires:  expires,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
			SameSite: c.SameSite,
		}
	}
}

func (j *trackedJar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.underlying.Cookies(u)
}

func (j *trackedJar) export() []state.StoredCookie {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := j.clock.Now()
	out := make([]state.StoredCookie, 0, len(j.cookies))
	for _, sc := range j.cookies {
		if !sc.Expires.IsZero() && !sc.Expires.After(now) {
			continue
		}
		out = append(out, sc)
	}

	slices.SortFunc(out, func(a, b state.StoredCookie) int {
		if c := cmp.Compare(a.Domain, b.Domain); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})

	return out
}

func defaultCookiePath(u *url.URL) string {
	if u == nil || u.Path == "" || !strings.HasPrefix(u.Path, "/") {
		return "/"
	}
	i := strings.LastIndex(u.Path, "/")
	if i <= 0 {
		return "/"
	}
	return u.Path[:i]
}

func resolveCookieDomain(rawDomain string, u *url.URL) (domain string, hostOnly bool, ok bool) {
	if u == nil {
		return "", false, false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false, false
	}

	trimmed := strings.TrimSpace(rawDomain)
	if trimmed == "" {
		return host, true, true
	}

	domain = strings.ToLower(strings.TrimPrefix(trimmed, "."))
	if domain == "" || strings.HasPrefix(domain, ".") {
		return "", false, false
	}

	if net.ParseIP(domain) != nil || net.ParseIP(host) != nil {
		if host != domain {
			return "", false, false
		}
		return domain, true, true
	}

	if host != domain && !strings.HasSuffix(host, "."+domain) {
		return "", false, false
	}

	ps := publicsuffix.List.PublicSuffix(domain)
	if ps == domain {
		if host != domain {
			return "", false, false
		}
		return domain, true, true
	}

	return domain, false, true
}

func urlHost(domain string) string {
	if strings.Contains(domain, ":") && !strings.HasPrefix(domain, "[") {
		return "[" + domain + "]"
	}
	return domain
}

var _ http.CookieJar = (*trackedJar)(nil)
