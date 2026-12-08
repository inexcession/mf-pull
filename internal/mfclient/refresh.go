package mfclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type refreshResponse struct {
	Status           string `json:"status"`
	AccountsUpdating bool   `json:"accounts_updating"`
	Accepted         bool   `json:"accepted"`
}

// RequestBulkRefresh sends a bulk account refresh request and strictly validates
// that the server explicitly acknowledged the refresh.
func (c *Client) RequestBulkRefresh(ctx context.Context) (RefreshAck, error) {
	refreshURL := joinEndpointURL(c.baseURL, c.endpoints.RefreshPath)
	headers := map[string]string{
		"Accept":           "application/json",
		"X-Requested-With": "XMLHttpRequest",
	}
	if token := c.getCSRFToken(); token != "" {
		headers["X-CSRF-Token"] = token
	}

	res, err := c.doAndRead(withRefreshRequest(ctx), http.MethodPost, refreshURL, headers, nil)
	if err != nil {
		return RefreshAck{}, err
	}

	if res.statusCode == http.StatusUnauthorized ||
		res.statusCode == http.StatusForbidden {
		return RefreshAck{}, ErrSessionExpired
	}

	if isRedirectStatus(res.statusCode) {
		if c.isConfirmedSignInRedirect(res.location) {
			return RefreshAck{}, ErrSessionExpired
		}
		return RefreshAck{}, c.scrubber.ScrubError(
			fmt.Errorf("%w: unexpected redirect status %d", ErrUnacknowledgedRefresh, res.statusCode),
		)
	}

	if res.statusCode == http.StatusAccepted || res.statusCode == http.StatusOK {
		if ack, ok := parseOKRefreshBody(res.body); ok {
			return ack, nil
		}
	}

	if isInteractiveChallenge(res.body) {
		return RefreshAck{}, ErrInteractiveChallenge
	}

	if res.statusCode < http.StatusInternalServerError &&
		isStructuredAuthPage(res.body, func(action string) bool {
			return c.isConfirmedAuthFormAction(res.finalURL, action)
		}) {
		return RefreshAck{}, ErrSessionExpired
	}

	if res.statusCode == http.StatusAccepted {
		return parseAcceptedRefreshBody(res.body), nil
	}

	if res.statusCode == http.StatusOK {
		return RefreshAck{}, ErrUnacknowledgedRefresh
	}

	return RefreshAck{}, c.scrubber.ScrubError(
		fmt.Errorf("%w: unexpected status %d", ErrUnacknowledgedRefresh, res.statusCode),
	)
}

func parseAcceptedRefreshBody(body string) RefreshAck {
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") {
		var parsed refreshResponse
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			status := strings.TrimSpace(parsed.Status)
			if status == "" {
				status = "accepted"
			}
			return RefreshAck{
				Status:           status,
				AccountsUpdating: parsed.AccountsUpdating,
			}
		}
	}
	return RefreshAck{Status: "accepted"}
}

func parseOKRefreshBody(body string) (RefreshAck, bool) {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") {
		return RefreshAck{}, false
	}

	var parsed refreshResponse
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return RefreshAck{}, false
	}

	status := strings.TrimSpace(parsed.Status)
	if !parsed.Accepted && !isAcceptedRefreshStatus(status) {
		return RefreshAck{}, false
	}

	if status == "" {
		status = "accepted"
	}
	return RefreshAck{
		Status:           status,
		AccountsUpdating: parsed.AccountsUpdating,
	}, true
}

func isAcceptedRefreshStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "accepted", "queued", "updating":
		return true
	default:
		return false
	}
}
