package mfclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
		c.logAuthDiagnostic(ctx, "check_session_challenge", res, extractMFIDSPAPage(res.body).mainID)
		return ErrInteractiveChallenge
	}

	if isSignInPage(res.body) || isTOTPPage(res.body) {
		c.logAuthDiagnostic(ctx, "check_session_unauthenticated", res, extractMFIDSPAPage(res.body).mainID)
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

	c.logAuthDiagnostic(ctx, "check_session_unauthenticated", res, extractMFIDSPAPage(res.body).mainID)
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

	spa1 := extractMFIDSPAPage(res1.body)
	if spa1.stage == mfidStageEmail && len(spa1.authorizationParams) == 0 && !sameOrigin(c.baseURL, c.idURL) {
		appSignInURL := joinEndpointURL(c.baseURL, c.endpoints.SignInPath)
		appRes, appErr := c.doAndRead(signInCtx, http.MethodGet, appSignInURL, nil, nil)
		if appErr != nil {
			return appErr
		}
		if isInteractiveChallenge(appRes.body) {
			return ErrInteractiveChallenge
		}
		if appRes.statusCode >= http.StatusBadRequest {
			return c.scrubber.ScrubError(fmt.Errorf("app sign-in page returned status %d", appRes.statusCode))
		}
		res1 = appRes
		spa1 = extractMFIDSPAPage(res1.body)
	}

	switch spa1.stage {
	case mfidStageEmail, mfidStagePassword, mfidStageTOTP, mfidStagePasskeyPromo:
		return c.signInMFIDSPA(ctx, signInCtx, creds, res1, spa1)
	case mfidStageNone:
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
		c.logAuthDiagnostic(ctx, "totp_challenge", res3, extractMFIDSPAPage(res3.body).mainID)
		return ErrInteractiveChallenge
	}
	if res3.statusCode == http.StatusUnauthorized || res3.statusCode == http.StatusForbidden {
		c.logAuthDiagnostic(ctx, "totp_rejected", res3, extractMFIDSPAPage(res3.body).mainID)
		return ErrInvalidTOTP
	}
	if !sameOrigin(c.baseURL, c.idURL) && sameOrigin(res3.finalURL, c.baseURL) && res3.statusCode < http.StatusBadRequest {
		return nil
	}
	if !isAuthenticatedPage(res3.body) &&
		(isTOTPPage(res3.body) || isSignInPage(res3.body) || hasAuthErrorIndicator(res3.body)) {
		c.logAuthDiagnostic(ctx, "totp_rejected", res3, extractMFIDSPAPage(res3.body).mainID)
		return ErrInvalidTOTP
	}
	if res3.statusCode >= http.StatusBadRequest {
		return c.scrubber.ScrubError(fmt.Errorf("totp submit failed with status %d", res3.statusCode))
	}

	return nil
}

func (c *Client) signInMFIDSPA(
	ctx context.Context,
	signInCtx context.Context,
	creds secrets.Store,
	res httpResult,
	spa mfidSPAPage,
) error {
	var email string
	var err error

	if spa.stage == mfidStageEmail {
		email, err = creds.Email(ctx)
		if err != nil {
			return c.scrubber.ScrubError(fmt.Errorf("retrieve email: %w", err))
		}
		c.scrubber.Add(email)

		emailPostURL := joinEndpointURL(c.idURL, "/sign_in/email")
		if err = c.validateSignInDestination(emailPostURL, "email form"); err != nil {
			return err
		}

		emailVals := buildMFIDSPAFormValues(spa)
		emailVals.Set("mfid_user[email]", email)
		emailVals.Set("mfid_user[password]", "")

		res, err = c.doAndRead(signInCtx, http.MethodPost, emailPostURL, nil, emailVals)
		if err != nil {
			return err
		}
		if isInteractiveChallenge(res.body) {
			return ErrInteractiveChallenge
		}
		if res.statusCode == http.StatusUnauthorized || res.statusCode == http.StatusForbidden {
			c.logAuthDiagnostic(ctx, "email_rejected", res, extractMFIDSPAPage(res.body).mainID)
			return ErrInvalidCredentials
		}
		if res.statusCode >= http.StatusBadRequest {
			return c.scrubber.ScrubError(fmt.Errorf("email submit failed with status %d", res.statusCode))
		}

		spa = extractMFIDSPAPage(res.body)
		if spa.stage == mfidStageEmail {
			c.logAuthDiagnostic(ctx, "email_rejected", res, spa.mainID)
			return ErrInvalidCredentials
		}
	}

	switch spa.stage {
	case mfidStagePassword:
		submitEmail := spa.emailValue
		if submitEmail != "" {
			c.scrubber.Add(submitEmail)
		} else {
			if email == "" {
				email, err = creds.Email(ctx)
				if err != nil {
					return c.scrubber.ScrubError(fmt.Errorf("retrieve email: %w", err))
				}
				c.scrubber.Add(email)
			}
			submitEmail = email
		}

		pwPostURL := joinEndpointURL(c.idURL, c.endpoints.SignInPath)
		if err = c.validateSignInDestination(pwPostURL, "password form"); err != nil {
			return err
		}

		password, pwErr := creds.Password(ctx)
		if pwErr != nil {
			return c.scrubber.ScrubError(fmt.Errorf("retrieve password: %w", pwErr))
		}
		c.scrubber.Add(password)

		pwVals := buildMFIDSPAFormValues(spa)
		pwVals.Set("mfid_user[email]", submitEmail)
		pwVals.Set("mfid_user[password]", password)

		res, err = c.doAndRead(signInCtx, http.MethodPost, pwPostURL, nil, pwVals)
		if err != nil {
			return err
		}
		if isInteractiveChallenge(res.body) {
			return ErrInteractiveChallenge
		}
		if res.statusCode == http.StatusUnauthorized || res.statusCode == http.StatusForbidden {
			c.logAuthDiagnostic(ctx, "password_rejected", res, extractMFIDSPAPage(res.body).mainID)
			return ErrInvalidCredentials
		}

		spa = extractMFIDSPAPage(res.body)
		switch {
		case spa.stage == mfidStageTOTP:
			res, spa, err = c.submitMFIDSPATOTP(ctx, signInCtx, creds, spa)
			if err != nil {
				return err
			}
		case spa.stage == mfidStagePasskeyPromo:
		case !sameOrigin(c.baseURL, c.idURL) && sameOrigin(res.finalURL, c.baseURL) && res.statusCode < http.StatusBadRequest:
			return c.CheckSession(ctx)
		case isTOTPPage(res.body):
			if err = c.submitTOTP(ctx, signInCtx, creds, res); err != nil {
				return err
			}
			return c.CheckSession(ctx)
		case spa.stage == mfidStagePassword || spa.stage == mfidStageEmail || isSignInPage(res.body) || hasAuthErrorIndicator(res.body):
			c.logAuthDiagnostic(ctx, "password_rejected", res, spa.mainID)
			return ErrInvalidCredentials
		case res.statusCode >= http.StatusBadRequest:
			return c.scrubber.ScrubError(fmt.Errorf("password submit failed with status %d", res.statusCode))
		}
	case mfidStageTOTP:
		res, spa, err = c.submitMFIDSPATOTP(ctx, signInCtx, creds, spa)
		if err != nil {
			return err
		}
	case mfidStageNone, mfidStageEmail, mfidStagePasskeyPromo:
	}

	if spa.stage == mfidStagePasskeyPromo {
		skipURL := joinEndpointURL(c.idURL, "/passkey_promotion/finalize_passkey_setup")
		if spa.authParamsQuery != "" {
			skipURL += "?" + spa.authParamsQuery
		}
		if err = c.validateSignInDestination(skipURL, "passkey promotion skip"); err != nil {
			return err
		}
		res, err = c.doAndRead(signInCtx, http.MethodGet, skipURL, nil, nil)
		if err != nil {
			return err
		}
		if isInteractiveChallenge(res.body) {
			return ErrInteractiveChallenge
		}
		if res.statusCode >= http.StatusBadRequest {
			return c.scrubber.ScrubError(fmt.Errorf("passkey promotion skip failed with status %d", res.statusCode))
		}
	}

	return c.CheckSession(ctx)
}

func (c *Client) submitMFIDSPATOTP(
	ctx context.Context,
	signInCtx context.Context,
	creds secrets.Store,
	spa mfidSPAPage,
) (httpResult, mfidSPAPage, error) {
	totpPostURL := joinEndpointURL(c.idURL, "/two_factor_auth")
	if err := c.validateSignInDestination(totpPostURL, "totp form"); err != nil {
		return httpResult{}, mfidSPAPage{}, err
	}

	seed, err := creds.TOTPSeed(ctx)
	if err != nil {
		return httpResult{}, mfidSPAPage{}, c.scrubber.ScrubError(fmt.Errorf("retrieve totp seed: %w", err))
	}
	c.scrubber.Add(seed)

	code, err := totp.Generate(seed, c.clock.Now())
	if err != nil {
		return httpResult{}, mfidSPAPage{}, c.scrubber.ScrubError(fmt.Errorf("generate totp code: %w", err))
	}
	c.scrubber.Add(code)

	totpVals := buildMFIDSPAFormValues(spa)
	totpVals.Set("otp_attempt", code)

	res3, err := c.doAndRead(signInCtx, http.MethodPost, totpPostURL, nil, totpVals)
	if err != nil {
		return httpResult{}, mfidSPAPage{}, err
	}
	spa3 := extractMFIDSPAPage(res3.body)
	if isInteractiveChallenge(res3.body) {
		c.logAuthDiagnostic(ctx, "totp_challenge", res3, spa3.mainID)
		return httpResult{}, mfidSPAPage{}, ErrInteractiveChallenge
	}
	if res3.statusCode == http.StatusUnauthorized || res3.statusCode == http.StatusForbidden {
		c.logAuthDiagnostic(ctx, "totp_rejected", res3, spa3.mainID)
		return httpResult{}, mfidSPAPage{}, ErrInvalidTOTP
	}
	if !sameOrigin(c.baseURL, c.idURL) && sameOrigin(res3.finalURL, c.baseURL) && res3.statusCode < http.StatusBadRequest {
		return res3, spa3, nil
	}

	if spa3.stage == mfidStageTOTP ||
		spa3.stage == mfidStageEmail ||
		spa3.stage == mfidStagePassword ||
		(spa3.stage == mfidStageNone && !isAuthenticatedPage(res3.body) &&
			(isTOTPPage(res3.body) || isSignInPage(res3.body) || hasAuthErrorIndicator(res3.body))) {
		c.logAuthDiagnostic(ctx, "totp_rejected", res3, spa3.mainID)
		return httpResult{}, mfidSPAPage{}, ErrInvalidTOTP
	}
	if res3.statusCode >= http.StatusBadRequest {
		return httpResult{}, mfidSPAPage{}, c.scrubber.ScrubError(fmt.Errorf("totp submit failed with status %d", res3.statusCode))
	}

	return res3, spa3, nil
}

func (c *Client) logAuthDiagnostic(ctx context.Context, stage string, res httpResult, mainID string) {
	if c.logger == nil {
		return
	}
	finalHost := ""
	finalPath := ""
	if res.finalURL != nil {
		finalHost = res.finalURL.Host
		finalPath = res.finalURL.Path
	}
	c.logger.WarnContext(
		ctx,
		"authentication stage diagnostic",
		slog.String("stage", stage),
		slog.Int("status_code", res.statusCode),
		slog.String("final_host", finalHost),
		slog.String("final_path", finalPath),
		slog.String("main_id", mainID),
	)
}

func buildMFIDSPAFormValues(spa mfidSPAPage) url.Values {
	vals := url.Values{}
	vals.Set("_method", "post")
	if spa.csrfToken != "" {
		vals.Set("authenticity_token", spa.csrfToken)
	}
	for k, v := range spa.authorizationParams {
		if v != "" {
			vals.Set(k, v)
		}
	}
	return vals
}
