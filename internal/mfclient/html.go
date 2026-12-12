package mfclient

import (
	"encoding/json"
	"strings"

	"golang.org/x/net/html"
)

type mfidSPAStage string

const (
	mfidStageNone         mfidSPAStage = ""
	mfidStageEmail        mfidSPAStage = "js-no-auth-sessions-new"
	mfidStagePassword     mfidSPAStage = "js-no-auth-sessions-password" //nolint:gosec // G101: DOM element ID for Money Forward ID React SPA stage
	mfidStageTOTP         mfidSPAStage = "js-no-auth-two-factor-auths-totp"
	mfidStagePasskeyPromo mfidSPAStage = "js-mfid-users-passkey-promotions-show" //nolint:gosec // G101: DOM element ID for Money Forward ID React SPA stage
)

type mfidSPAPage struct {
	stage               mfidSPAStage
	mainID              string
	csrfToken           string
	authorizationParams map[string]string
	authParamsQuery     string
	emailValue          string
}

type parsedForm struct {
	found         bool
	action        string
	csrfToken     string
	emailField    string
	passwordField string
	otpField      string
}

type pageSignals struct {
	hasChallengeAttr     bool
	hasAuthenticatedAttr bool
	hasErrorAttr         bool
	mfPage               string
	mainID               string
	hasPasswordInput     bool
	hasSignInFormAction  bool
	title                string
	searchable           string
}

func parseHTML(body string) *html.Node {
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	return doc
}

func attrValue(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return strings.TrimSpace(a.Val), true
		}
	}
	return "", false
}

func hasTruthyAttr(n *html.Node, key string) bool {
	val, ok := attrValue(n, key)
	return ok && !strings.EqualFold(val, "false")
}

func nodeText(n *html.Node) string {
	var b strings.Builder
	for d := range n.Descendants() {
		if d.Type == html.TextNode {
			b.WriteString(d.Data)
		}
	}
	return b.String()
}

func extractMetaCSRFToken(body string) string {
	doc := parseHTML(body)
	if doc == nil {
		return ""
	}
	return extractMetaCSRFTokenFromDoc(doc)
}

func extractMetaCSRFTokenFromDoc(doc *html.Node) string {
	for n := range doc.Descendants() {
		if n.Type == html.ElementNode && n.Data == "meta" {
			name, _ := attrValue(n, "name")
			content, _ := attrValue(n, "content")
			if strings.EqualFold(name, "csrf-token") && content != "" {
				return content
			}
		}
	}
	return ""
}

type formCandidate struct {
	action           string
	method           string
	csrfToken        string
	emailField       string
	passwordField    string
	passwordByType   bool
	explicitOTPField string
	genericOTPField  string
}

func extractPasswordForm(body string) parsedForm {
	return extractBestForm(body, isQualifiedPasswordForm, scorePasswordForm)
}

func extractTOTPForm(body string) parsedForm {
	return extractBestForm(body, isQualifiedTOTPForm, scoreTOTPForm)
}

func isQualifiedPasswordForm(c formCandidate) bool {
	if c.method == "get" || isSearchLikeAction(c.action) {
		return false
	}
	return c.passwordField != ""
}

func isQualifiedTOTPForm(c formCandidate) bool {
	if c.method == "get" || isSearchLikeAction(c.action) || c.passwordField != "" {
		return false
	}
	return c.explicitOTPField != "" || (isTOTPLikeAction(c.action) && c.genericOTPField != "")
}

func extractBestForm(
	body string,
	qualifyFn func(formCandidate) bool,
	scoreFn func(formCandidate) int,
) parsedForm {
	doc := parseHTML(body)
	if doc == nil {
		return parsedForm{}
	}

	var best formCandidate
	bestScore := 0
	found := false
	sawAnyForm := false

	for n := range doc.Descendants() {
		if n.Type != html.ElementNode || n.Data != "form" {
			continue
		}
		sawAnyForm = true
		candidate := parseFormCandidate(n)
		if !qualifyFn(candidate) {
			continue
		}
		score := scoreFn(candidate)
		if !found || score > bestScore {
			best = candidate
			bestScore = score
			found = true
		}
	}

	if !sawAnyForm {
		docCandidate := parseFormCandidate(doc)
		if qualifyFn(docCandidate) {
			best = docCandidate
			found = true
		}
	}

	if !found {
		return parsedForm{}
	}

	if best.csrfToken == "" {
		best.csrfToken = extractMetaCSRFTokenFromDoc(doc)
	}

	otpField := best.explicitOTPField
	if otpField == "" {
		otpField = best.genericOTPField
	}
	return parsedForm{
		found:         true,
		action:        best.action,
		csrfToken:     best.csrfToken,
		emailField:    best.emailField,
		passwordField: best.passwordField,
		otpField:      otpField,
	}
}

func parseFormCandidate(root *html.Node) formCandidate {
	var c formCandidate
	if root.Type == html.ElementNode && root.Data == "form" {
		c.action, _ = attrValue(root, "action")
		method, _ := attrValue(root, "method")
		c.method = strings.ToLower(strings.TrimSpace(method))
	}

	for n := range root.Descendants() {
		if n.Type != html.ElementNode || n.Data != "input" {
			continue
		}
		name, _ := attrValue(n, "name")
		if name == "" {
			continue
		}
		lowerName := strings.ToLower(name)
		rawType, _ := attrValue(n, "type")
		inputType := strings.ToLower(rawType)
		val, _ := attrValue(n, "value")

		if lowerName == "authenticity_token" && val != "" {
			if c.csrfToken == "" {
				c.csrfToken = val
			}
			continue
		}
		if isNonDataInputType(inputType) {
			continue
		}
		if inputType == "email" || strings.Contains(lowerName, "email") {
			if c.emailField == "" {
				c.emailField = name
			}
			continue
		}
		if inputType == "password" {
			if !c.passwordByType {
				c.passwordField = name
				c.passwordByType = true
			}
			continue
		}
		if strings.Contains(lowerName, "password") {
			if c.passwordField == "" {
				c.passwordField = name
			}
			continue
		}
		autocomplete, _ := attrValue(n, "autocomplete")
		if isOTPFieldName(lowerName) || strings.EqualFold(autocomplete, "one-time-code") {
			if c.explicitOTPField == "" {
				c.explicitOTPField = name
			}
			continue
		}
		if isTextualInputType(inputType) && !isIgnoredFormField(lowerName) {
			if c.genericOTPField == "" {
				c.genericOTPField = name
			}
		}
	}

	return c
}

func scorePasswordForm(c formCandidate) int {
	score := 0
	if c.passwordField != "" {
		score += 100
	}
	if c.emailField != "" {
		score += 30
	}
	if isAuthLikeAction(c.action) {
		score += 25
	}
	switch c.method {
	case "post":
		score += 10
	case "get":
		score -= 20
	}
	if isSearchLikeAction(c.action) {
		score -= 50
	}
	if c.csrfToken != "" {
		score += 5
	}
	if c.action != "" {
		score += 2
	}
	return score
}

func scoreTOTPForm(c formCandidate) int {
	score := 0
	if c.explicitOTPField != "" {
		score += 100
	}
	if isTOTPLikeAction(c.action) {
		score += 40
	}
	switch c.method {
	case "post":
		score += 15
	case "get":
		score -= 25
	}
	if isSearchLikeAction(c.action) {
		score -= 50
	}
	if c.passwordField != "" {
		score -= 30
	}
	if c.genericOTPField != "" {
		score += 10
	}
	if c.csrfToken != "" {
		score += 5
	}
	if c.action != "" {
		score += 2
	}
	return score
}

func isAuthLikeAction(action string) bool {
	lower := strings.ToLower(action)
	return containsAny(lower, "sign_in", "signin", "login", "mfid", "password", "auth", "session")
}

func isTOTPLikeAction(action string) bool {
	lower := strings.ToLower(action)
	return containsAny(lower, "totp", "otp", "two_factor", "two-factor", "2fa", "mfa", "verify")
}

func isSearchLikeAction(action string) bool {
	return strings.Contains(strings.ToLower(action), "search")
}

func isNonDataInputType(inputType string) bool {
	switch inputType {
	case "hidden", "submit", "button", "reset", "image", "checkbox", "radio", "file":
		return true
	default:
		return false
	}
}

func isOTPFieldName(lowerName string) bool {
	return strings.Contains(lowerName, "otp") ||
		strings.Contains(lowerName, "totp") ||
		lowerName == "code" ||
		strings.Contains(lowerName, "verification_code")
}

func isTextualInputType(inputType string) bool {
	switch inputType {
	case "", "text", "tel", "number":
		return true
	default:
		return false
	}
}

func isIgnoredFormField(lowerName string) bool {
	switch lowerName {
	case "utf8", "_method", "commit", "authenticity_token":
		return true
	default:
		return false
	}
}

func extractPageSignals(body string) pageSignals {
	doc := parseHTML(body)
	if doc == nil {
		return pageSignals{searchable: strings.ToLower(body)}
	}

	var signals pageSignals
	var b strings.Builder

	for n := range doc.Descendants() {
		switch n.Type {
		case html.ElementNode:
			if hasTruthyAttr(n, "data-mf-challenge") {
				signals.hasChallengeAttr = true
			}
			if hasTruthyAttr(n, "data-mf-authenticated") {
				signals.hasAuthenticatedAttr = true
			}
			if hasTruthyAttr(n, "data-mf-error") {
				signals.hasErrorAttr = true
			}
			if val, ok := attrValue(n, "data-mf-page"); ok && val != "" && signals.mfPage == "" {
				signals.mfPage = strings.ToLower(val)
			}

			isCSRFMeta := false
			isCSRFInput := false
			switch n.Data {
			case "main":
				if idVal, ok := attrValue(n, "id"); ok && idVal != "" && signals.mainID == "" {
					signals.mainID = strings.ToLower(idVal)
				}
			case "meta":
				metaName, _ := attrValue(n, "name")
				isCSRFMeta = strings.EqualFold(metaName, "csrf-token")
			case "input":
				inputType, _ := attrValue(n, "type")
				if strings.EqualFold(inputType, "password") {
					signals.hasPasswordInput = true
				}
				inputName, _ := attrValue(n, "name")
				isCSRFInput = strings.EqualFold(inputName, "authenticity_token")
			case "form":
				action, _ := attrValue(n, "action")
				lowerAction := strings.ToLower(action)
				if strings.Contains(lowerAction, "sign_in") ||
					strings.Contains(lowerAction, "login") ||
					strings.Contains(lowerAction, "mfid") {
					signals.hasSignInFormAction = true
				}
			case "title":
				if signals.title == "" {
					signals.title = strings.ToLower(nodeText(n))
				}
			}

			for _, a := range n.Attr {
				if isCSRFMeta && strings.EqualFold(a.Key, "content") {
					continue
				}
				if isCSRFInput && strings.EqualFold(a.Key, "value") {
					continue
				}
				b.WriteByte(' ')
				b.WriteString(strings.ToLower(a.Key))
				b.WriteByte('=')
				b.WriteString(strings.ToLower(a.Val))
				b.WriteByte(' ')
			}

		case html.TextNode:
			if n.Parent == nil || n.Parent.Type != html.ElementNode || (n.Parent.Data != "script" && n.Parent.Data != "style") {
				b.WriteString(strings.ToLower(n.Data))
			}

		case html.ErrorNode, html.DocumentNode, html.CommentNode, html.DoctypeNode, html.RawNode:
		}
	}

	signals.searchable = b.String()
	return signals
}

func containsAny(s string, markers ...string) bool {
	for _, m := range markers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

func isInteractiveChallenge(body string) bool {
	return isInteractiveChallengeSignals(extractPageSignals(body))
}

func isInteractiveChallengeSignals(s pageSignals) bool {
	if s.hasChallengeAttr || isMFIDInteractiveChallengeMainID(s.mainID) {
		return true
	}
	return containsAny(s.searchable,
		"captcha",
		"turnstile",
		"device_verification",
		"device verification",
		"email_verification",
		"email verification",
		"verify you are human",
		"are you a robot",
		"challenge-platform",
	)
}

func isTOTPPage(body string) bool {
	return isTOTPPageSignals(extractPageSignals(body))
}

func isTOTPPageSignals(s pageSignals) bool {
	if s.mfPage == "totp" ||
		s.mfPage == "two_factor" ||
		s.mainID == string(mfidStageTOTP) ||
		strings.Contains(s.searchable, "otp_attempt") {
		return true
	}
	if !hasAuthenticatedSignals(s) {
		return containsAny(s.searchable,
			"totp",
			"two_factor",
			"two-factor",
			"2fa",
			"one-time",
			"one_time",
			"verification_code",
			"otp_code",
			"authenticator",
		)
	}
	return false
}

func isSignInPage(body string) bool {
	return isSignInPageSignals(extractPageSignals(body))
}

func isSignInPageSignals(s pageSignals) bool {
	if isTOTPPageSignals(s) || s.mainID == string(mfidStagePasskeyPromo) {
		return false
	}
	if s.mfPage == "sign_in" ||
		s.mainID == string(mfidStageEmail) ||
		s.mainID == string(mfidStagePassword) ||
		s.hasPasswordInput ||
		s.hasSignInFormAction ||
		strings.Contains(s.searchable, "mfid_user") {
		return true
	}
	if containsAny(s.title, "sign in", "sign_in", "login") {
		return true
	}
	if !hasAuthenticatedSignals(s) {
		return containsAny(s.searchable, "sign_in", "login", "mfid", "password")
	}
	return false
}

func isStructuredAuthPage(body string, isRecognizedFormAction func(string) bool) bool {
	doc := parseHTML(body)
	if doc == nil {
		return false
	}
	for n := range doc.Descendants() {
		if n.Type != html.ElementNode {
			continue
		}
		if val, ok := attrValue(n, "data-mf-page"); ok {
			switch strings.ToLower(val) {
			case "sign_in", "totp", "two_factor":
				return true
			}
		}
		if n.Data == "form" && isStructuredAuthForm(n, isRecognizedFormAction) {
			return true
		}
	}
	return false
}

func isStructuredAuthForm(form *html.Node, isRecognizedFormAction func(string) bool) bool {
	if isRecognizedFormAction == nil {
		return false
	}
	action, _ := attrValue(form, "action")
	if !isRecognizedFormAction(action) {
		return false
	}
	for n := range form.Descendants() {
		if n.Type != html.ElementNode || n.Data != "input" {
			continue
		}
		inputType, _ := attrValue(n, "type")
		if strings.EqualFold(inputType, "password") {
			return true
		}
		inputName, _ := attrValue(n, "name")
		lowerName := strings.ToLower(inputName)
		if strings.Contains(lowerName, "mfid_user") || isOTPFieldName(lowerName) {
			return true
		}
	}
	return false
}

func isAuthenticatedPage(body string) bool {
	s := extractPageSignals(body)
	if isInteractiveChallengeSignals(s) || isSignInPageSignals(s) || isTOTPPageSignals(s) {
		return false
	}
	return hasAuthenticatedSignals(s)
}

func hasAuthenticatedSignals(s pageSignals) bool {
	if s.hasAuthenticatedAttr {
		return true
	}
	return containsAny(s.searchable,
		"accounts_summary",
		"faggregation_queue2",
		"refresh_all",
		"logout",
		"sign_out",
	)
}

func hasAuthErrorIndicator(body string) bool {
	s := extractPageSignals(body)
	if s.hasErrorAttr {
		return true
	}
	return containsAny(s.searchable,
		"invalid",
		"incorrect",
		"wrong",
		"rejected",
		"authentication failed",
		"login failed",
	)
}

func isMFIDInteractiveChallengeMainID(id string) bool {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "js-no-auth-email-otp-show",
		"js-no-auth-email-verifications-new",
		"js-no-auth-two-factor-auths-sms",
		"js-no-auth-two-factor-auths-recovery":
		return true
	default:
		return false
	}
}

func extractMFIDSPAPage(body string) mfidSPAPage {
	doc := parseHTML(body)
	if doc == nil {
		return mfidSPAPage{}
	}

	page := mfidSPAPage{
		csrfToken: extractMetaCSRFTokenFromDoc(doc),
	}

	for n := range doc.Descendants() {
		if n.Type != html.ElementNode {
			continue
		}
		if n.Data == "main" && page.mainID == "" {
			if idVal, ok := attrValue(n, "id"); ok && idVal != "" {
				page.mainID = strings.ToLower(idVal)
				switch mfidSPAStage(page.mainID) {
				case mfidStageEmail:
					page.stage = mfidStageEmail
				case mfidStagePassword:
					page.stage = mfidStagePassword
				case mfidStageTOTP:
					page.stage = mfidStageTOTP
				case mfidStagePasskeyPromo:
					page.stage = mfidStagePasskeyPromo
				case mfidStageNone:
				}
			}
			continue
		}
		if n.Data == "script" {
			scriptText := nodeText(n)
			if !strings.Contains(scriptText, "gon.") {
				continue
			}
			var rawParams map[string]any
			if decodeGonJSONValue(scriptText, "gon.authorizationParams=", &rawParams) && len(rawParams) > 0 {
				if page.authorizationParams == nil {
					page.authorizationParams = make(map[string]string, len(rawParams))
				}
				for k, v := range rawParams {
					if s, ok := v.(string); ok && s != "" {
						page.authorizationParams[k] = s
					}
				}
			}
			var queryStr string
			if decodeGonJSONValue(scriptText, "gon.authorizationParamsQueryString=", &queryStr) && queryStr != "" {
				page.authParamsQuery = queryStr
			}
			var emailPtr *string
			if decodeGonJSONValue(scriptText, "gon.emailValue=", &emailPtr) && emailPtr != nil && *emailPtr != "" {
				page.emailValue = *emailPtr
			}
		}
	}

	return page
}

func decodeGonJSONValue(scriptText, prefix string, dst any) bool {
	idx := strings.Index(scriptText, prefix)
	if idx == -1 {
		return false
	}
	rest := strings.TrimSpace(scriptText[idx+len(prefix):])
	if rest == "" {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(rest))
	return dec.Decode(dst) == nil
}
