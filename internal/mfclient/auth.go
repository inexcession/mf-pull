package mfclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"mf-pull/internal/secrets"
	"mf-pull/internal/totp"
)

// CheckSession verifies that the client currently holds a valid authenticated
// session by requesting the verification endpoint and inspecting redirects
// and HTML markers.
func (c *Client) CheckSession(ctx context.Context) error {
	verifyURL := joinEndpointURL(c.baseURL, c.endpoints.VerifyPath)
	res, err := c.doAndRead(ctx, http.MethodGet, verifyURL, nil, nil)
	if err != nil {
		return err
	}

	if isRedirectStatus(res.statusCode) {
		if res.location != nil && !c.isAllowedOrigin(res.location) {
			return c.scrubber.ScrubError(fmt.Errorf("%w: session check redirect target %q", errDisallowedOrigin, res.location.Redacted()))
		}
		return ErrSessionExpired
	}
	if res.statusCode == http.StatusUnauthorized ||
		res.statusCode == http.StatusForbidden {
		return ErrSessionExpired
	}

	if res.statusCode == http.StatusTooManyRequests || res.statusCode >= http.StatusInternalServerError {
		return c.scrubber.ScrubError(fmt.Errorf("check session failed with status %d", res.statusCode))
	}

	if isInteractiveChallenge(res.body) {
		return ErrInteractiveChallenge
	}

	if isSignInPage(res.body) || isTOTPPage(res.body) {
		return ErrSessionExpired
	}

	if res.statusCode == http.StatusOK && isAuthenticatedPage(res.body) {
		if res.finalURL == nil || !sameOrigin(res.finalURL, c.baseURL) {
			target := ""
			if res.finalURL != nil {
				target = res.finalURL.Redacted()
			}
			return c.scrubber.ScrubError(fmt.Errorf("%w: session verification final URL %q", errDisallowedOrigin, target))
		}
		return nil
	}

	return ErrSessionExpired
}

// SignIn authenticates against Money Forward using credentials retrieved lazily
// from creds, handling CSRF tokens and TOTP if prompted, and verifies the
// resulting session with CheckSession.
func (c *Client) SignIn(ctx context.Context, creds secrets.Store) error {
	if creds == nil {
		return errors.New("credentials store is required")
	}

	signInCtx := withSignInFlow(ctx)

	// Step 1: Fetch sign-in page for CSRF token and form action.
	signInURL := joinEndpointURL(c.idURL, c.endpoints.SignInPath)
	res1, err := c.doAndRead(signInCtx, http.MethodGet, signInURL, nil, nil)
	if err != nil {
		return err
	}
	if isInteractiveChallenge(res1.body) {
		return ErrInteractiveChallenge
	}
	if res1.statusCode >= http.StatusBadRequest {
		return c.scrubber.ScrubError(fmt.Errorf("sign-in page returned status %d", res1.statusCode))
	}

	form1 := extractPasswordForm(res1.body)
	if !form1.found {
		return c.scrubber.ScrubError(errors.New("sign-in page does not contain a password form"))
	}
	postURL, err := resolveActionURL(res1.finalURL, c.idURL, form1.action, c.endpoints.PasswordSubmitPath)
	if err != nil {
		return c.scrubber.ScrubError(err)
	}
	if err = c.validateSignInDestination(postURL, "password form"); err != nil {
		return err
	}

	emailField := form1.emailField
	if emailField == "" {
		emailField = "email"
	}
	passwordField := form1.passwordField
	if passwordField == "" {
		passwordField = "password"
	}

	// Step 2: Lazily load email and password, register with scrubber, and submit.
	email, err := creds.Email(ctx)
	if err != nil {
		return c.scrubber.ScrubError(fmt.Errorf("retrieve email: %w", err))
	}
	c.scrubber.Add(email)

	password, err := creds.Password(ctx)
	if err != nil {
		return c.scrubber.ScrubError(fmt.Errorf("retrieve password: %w", err))
	}
	c.scrubber.Add(password)

	formVals := url.Values{}
	formVals.Set(emailField, email)
	formVals.Set(passwordField, password)
	if form1.csrfToken != "" {
		formVals.Set("authenticity_token", form1.csrfToken)
	}

	res2, err := c.doAndRead(signInCtx, http.MethodPost, postURL, nil, formVals)
	if err != nil {
		return err
	}
	if isInteractiveChallenge(res2.body) {
		return ErrInteractiveChallenge
	}
	if res2.statusCode == http.StatusUnauthorized || res2.statusCode == http.StatusForbidden {
		return ErrInvalidCredentials
	}

	// Step 3: Handle TOTP prompt if requested.
	switch {
	case isTOTPPage(res2.body):
		if err := c.submitTOTP(ctx, signInCtx, creds, res2); err != nil {
			return err
		}
	case isSignInPage(res2.body) || hasAuthErrorIndicator(res2.body):
		return ErrInvalidCredentials
	case res2.statusCode >= http.StatusBadRequest:
		return c.scrubber.ScrubError(fmt.Errorf("password submit failed with status %d", res2.statusCode))
	}

	// Step 4: Verify authenticated session access.
	return c.CheckSession(ctx)
}

func (c *Client) submitTOTP(
	ctx context.Context,
	signInCtx context.Context,
	creds secrets.Store,
	totpPage httpResult,
) error {
	totpForm := extractTOTPForm(totpPage.body)
	if !totpForm.found {
		return c.scrubber.ScrubError(errors.New("totp page does not contain a verification form"))
	}
	totpPostURL, err := resolveActionURL(totpPage.finalURL, c.idURL, totpForm.action, c.endpoints.TOTPSubmitPath)
	if err != nil {
		return c.scrubber.ScrubError(err)
	}
	if err = c.validateSignInDestination(totpPostURL, "totp form"); err != nil {
		return err
	}

	seed, err := creds.TOTPSeed(ctx)
	if err != nil {
		return c.scrubber.ScrubError(fmt.Errorf("retrieve totp seed: %w", err))
	}
	c.scrubber.Add(seed)

	code, err := totp.Generate(seed, c.clock.Now())
	if err != nil {
		return c.scrubber.ScrubError(fmt.Errorf("generate totp code: %w", err))
	}
	c.scrubber.Add(code)

	otpField := totpForm.otpField
	if otpField == "" {
		otpField = "otp_attempt"
	}

	totpVals := url.Values{}
	totpVals.Set(otpField, code)
	if totpForm.csrfToken != "" {
		totpVals.Set("authenticity_token", totpForm.csrfToken)
	}

	res3, err := c.doAndRead(signInCtx, http.MethodPost, totpPostURL, nil, totpVals)
	if err != nil {
		return err
	}
	if isInteractiveChallenge(res3.body) {
		return ErrInteractiveChallenge
	}
	if res3.statusCode == http.StatusUnauthorized ||
		res3.statusCode == http.StatusForbidden ||
		isTOTPPage(res3.body) ||
		isSignInPage(res3.body) ||
		hasAuthErrorIndicator(res3.body) {
		return ErrInvalidTOTP
	}
	if res3.statusCode >= http.StatusBadRequest {
		return c.scrubber.ScrubError(fmt.Errorf("totp submit failed with status %d", res3.statusCode))
	}

	return nil
}
