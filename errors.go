package yopay

import "fmt"

// APIError represents a business error returned by YoPay Open API.
type APIError struct {
	Code      int
	Message   string
	RequestID string
}

func (e APIError) Error() string {
	if e.RequestID == "" {
		return fmt.Sprintf("yopay api error: code=%d message=%s", e.Code, e.Message)
	}
	return fmt.Sprintf("yopay api error: code=%d message=%s request_id=%s", e.Code, e.Message, e.RequestID)
}

// HTTPError represents a non-2xx HTTP response.
type HTTPError struct {
	StatusCode int
	Body       string
	RequestID  string
	Cause      error
}

func (e HTTPError) Error() string {
	if e.RequestID == "" {
		return fmt.Sprintf("yopay http error: status=%d", e.StatusCode)
	}
	return fmt.Sprintf("yopay http error: status=%d request_id=%s", e.StatusCode, e.RequestID)
}

// Unwrap exposes the original transport failure when the HTTP request could
// not be completed.
func (e HTTPError) Unwrap() error {
	return e.Cause
}

// SignatureError represents request or response signature errors.
type SignatureError struct {
	Message   string
	RequestID string
}

func (e SignatureError) Error() string {
	if e.RequestID == "" {
		return "yopay signature error: " + e.Message
	}
	return "yopay signature error: " + e.Message + " request_id=" + e.RequestID
}

// CryptoError represents encryption or decryption errors.
type CryptoError struct {
	Message   string
	RequestID string
}

func (e CryptoError) Error() string {
	if e.RequestID == "" {
		return "yopay crypto error: " + e.Message
	}
	return "yopay crypto error: " + e.Message + " request_id=" + e.RequestID
}

// ConfigError represents invalid SDK configuration.
type ConfigError struct {
	Message string
}

func (e ConfigError) Error() string {
	return "yopay config error: " + e.Message
}
