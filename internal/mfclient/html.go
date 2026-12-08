package mfclient

import (
	"net/url"
	"path"
	"strings"

	"golang.org/x/net/html"
)

type parsedForm struct {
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

func extractForm(body string) parsedForm {
	doc := parseHTML(body)
	if doc == nil {
		return parsedForm{}
	}

	var best parsedForm
	foundForm := false

	inspectInputs := func(root *html.Node, pf *parsedForm) {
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
				if pf.csrfToken == "" {
					pf.csrfToken = val
				}
				continue
			}
			if inputType == "email" || strings.Contains(lowerName, "email") {
				if pf.emailField == "" {
					pf.emailField = name
				}
				continue
			}
			if inputType == "password" || strings.Contains(lowerName, "password") {
				if pf.passwordField == "" {
					pf.passwordField = name
				}
				continue
			}
			if isOTPFieldName(lowerName) || (isTextualInputType(inputType) && !isIgnoredFormField(lowerName)) {
				if pf.otpField == "" {
					pf.otpField = name
				}
			}
		}
	}

	for n := range doc.Descendants() {
		if n.Type != html.ElementNode || n.Data != "form" {
			continue
		}
		action, _ := attrValue(n, "action")
		pf := parsedForm{action: action}
		inspectInputs(n, &pf)
		if !foundForm || (best.action == "" && pf.action != "") || pf.passwordField != "" || pf.otpField != "" {
			best = pf
			foundForm = true
			if pf.passwordField != "" || pf.otpField != "" {
				break
			}
		}
	}

	if !foundForm {
		inspectInputs(doc, &best)
	}

	if best.csrfToken == "" {
		best.csrfToken = extractMetaCSRFTokenFromDoc(doc)
	}
	return best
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
	if s.hasChallengeAttr {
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
	if s.mfPage == "totp" || s.mfPage == "two_factor" {
		return true
	}
	return containsAny(s.searchable,
		"otp_attempt",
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

func isSignInPage(body string) bool {
	return isSignInPageSignals(extractPageSignals(body))
}

func isSignInPageSignals(s pageSignals) bool {
	if isTOTPPageSignals(s) {
		return false
	}
	if s.mfPage == "sign_in" ||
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

func isStructuredAuthPage(body string, ep Endpoints, isAllowedOrigin func(*url.URL) bool) bool {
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
		if n.Data == "form" && isStructuredAuthForm(n, ep, isAllowedOrigin) {
			return true
		}
	}
	return false
}

func isStructuredAuthForm(form *html.Node, ep Endpoints, isAllowedOrigin func(*url.URL) bool) bool {
	action, _ := attrValue(form, "action")
	if !isRecognizedAuthFormAction(action, ep, isAllowedOrigin) {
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

func isRecognizedAuthFormAction(action string, ep Endpoints, isAllowedOrigin func(*url.URL) bool) bool {
	trimmed := strings.TrimSpace(action)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	if u.Scheme != "" || u.Host != "" {
		if isAllowedOrigin == nil || !isAllowedOrigin(u) {
			return false
		}
	}
	cleanedPath := strings.ToLower(strings.TrimRight(path.Clean("/"+strings.TrimSpace(u.Path)), "/"))
	if cleanedPath == "" {
		return false
	}
	candidates := []string{
		ep.SignInPath,
		ep.PasswordSubmitPath,
		ep.TOTPSubmitPath,
		"/sign_in",
		"/oauth/authorize",
		"/totp",
		"/two_factor",
		"/two-factor",
	}
	for _, candidate := range candidates {
		route := strings.ToLower(strings.TrimRight(path.Clean("/"+strings.TrimSpace(candidate)), "/"))
		if route != "" && (cleanedPath == route || strings.HasPrefix(cleanedPath, route+"/")) {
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
