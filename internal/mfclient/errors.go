package mfclient

import "errors"

var (
	// ErrSessionExpired indicates the session is missing, expired, or redirected to sign-in.
	ErrSessionExpired = errors.New("moneyforward session expired or unauthenticated")
	// ErrInvalidCredentials indicates the email or password was rejected.
	ErrInvalidCredentials = errors.New("moneyforward credentials rejected")
	// ErrInvalidTOTP indicates the TOTP code was rejected.
	ErrInvalidTOTP = errors.New("moneyforward totp code rejected")
	// ErrInteractiveChallenge indicates an interactive challenge (e.g., CAPTCHA or device verification) appeared.
	ErrInteractiveChallenge = errors.New("moneyforward interactive challenge required")
	// ErrUnacknowledgedRefresh indicates the server returned a response without an explicit refresh acknowledgement.
	ErrUnacknowledgedRefresh = errors.New("moneyforward refresh not explicitly acknowledged")
	// ErrTransportInterrupted indicates the connection dropped or timed out mid-request, leaving outcome unknown.
	ErrTransportInterrupted = errors.New("moneyforward request interrupted before response")
)

// RefreshAck represents a validated bulk refresh acknowledgement from Money Forward.
type RefreshAck struct {
	Status           string `json:"status"`
	AccountsUpdating bool   `json:"accounts_updating"`
}
