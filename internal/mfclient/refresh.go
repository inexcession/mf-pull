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
	Accepted         *bool  `json:"accepted"`
}

type refreshBodyVerdict int

const (
	refreshBodyUnknown refreshBodyVerdict = iota
	refreshBodyAcknowledged
	refreshBodyRejected
)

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
		ack, verdict := classifyJSONRefreshBody(res.body)
		switch verdict {
		case refreshBodyAcknowledged:
			return ack, nil
		case refreshBodyRejected:
			return RefreshAck{}, ErrUnacknowledgedRefresh
		case refreshBodyUnknown:
		}
	}

	if res.statusCode < http.StatusInternalServerError && isInteractiveChallenge(res.body) {
		return RefreshAck{}, ErrInteractiveChallenge
	}

	if res.statusCode < http.StatusInternalServerError &&
		isStructuredAuthPage(res.body, func(action string) bool {
			return c.isConfirmedAuthFormAction(res.finalURL, action)
		}) {
		return RefreshAck{}, ErrSessionExpired
	}

	if res.statusCode == http.StatusAccepted && strings.TrimSpace(res.body) == "" {
		return RefreshAck{Status: "accepted"}, nil
	}

	if res.statusCode == http.StatusOK || res.statusCode == http.StatusAccepted {
		return RefreshAck{}, ErrUnacknowledgedRefresh
	}

	return RefreshAck{}, c.scrubber.ScrubError(
		fmt.Errorf("%w: unexpected status %d", ErrUnacknowledgedRefresh, res.statusCode),
	)
}

func classifyJSONRefreshBody(body string) (RefreshAck, refreshBodyVerdict) {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") {
		return RefreshAck{}, refreshBodyUnknown
	}

	var parsed refreshResponse
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return RefreshAck{}, refreshBodyRejected
	}

	status := strings.TrimSpace(parsed.Status)
	if parsed.Accepted != nil {
		if !*parsed.Accepted {
			return RefreshAck{}, refreshBodyRejected
		}
		if status != "" && !isAcceptedRefreshStatus(status) {
			return RefreshAck{}, refreshBodyRejected
		}
		if status == "" {
			status = "accepted"
		}
		return RefreshAck{
			Status:           status,
			AccountsUpdating: parsed.AccountsUpdating,
		}, refreshBodyAcknowledged
	}

	if isAcceptedRefreshStatus(status) {
		return RefreshAck{
			Status:           status,
			AccountsUpdating: parsed.AccountsUpdating,
		}, refreshBodyAcknowledged
	}
	if status != "" {
		return RefreshAck{}, refreshBodyRejected
	}
	return RefreshAck{}, refreshBodyUnknown
}

func isAcceptedRefreshStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "accepted", "queued", "updating":
		return true
	default:
		return false
	}
}
