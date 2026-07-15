package yopay

import (
	"encoding/json"
	"net/http"
	"strings"
)

// VerifyAndDecryptNotify verifies and decrypts a YoPay platform notification
// delivered to the merchant notify_url.
func (c *Client) VerifyAndDecryptNotify(path string, headers http.Header, body []byte, out any) error {
	if c == nil {
		return ConfigError{Message: "client is nil"}
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return ConfigError{Message: "notify path is required"}
	}
	if strings.TrimSpace(c.config.SecretKey) == "" {
		return ConfigError{Message: "secret key is required"}
	}
	if strings.TrimSpace(c.config.MerchantPrivateKey) == "" {
		return ConfigError{Message: "merchant private key is required"}
	}
	timestamp := strings.TrimSpace(headers.Get(headerTimestamp))
	nonce := strings.TrimSpace(headers.Get(headerNonce))
	signature := strings.TrimSpace(headers.Get(headerSignature))
	requestID := strings.TrimSpace(headers.Get(headerRequestID))
	mchID := strings.TrimSpace(headers.Get(headerMchID))
	if timestamp == "" || nonce == "" || requestID == "" || signature == "" || mchID == "" {
		return SignatureError{Message: "notify signature headers are required", RequestID: requestID}
	}
	if mchID != c.config.MchID {
		return SignatureError{Message: "notify merchant id does not match client configuration", RequestID: requestID}
	}
	canonicalBody, err := CanonicalJSON(body)
	if err != nil {
		return SignatureError{Message: "notify body is not canonical json", RequestID: requestID}
	}
	signText := BuildSignText(http.MethodPost, path, c.config.MchID, timestamp, nonce, requestID, canonicalBody)
	if !VerifyHMACSHA256(c.config.SecretKey, signText, signature) {
		return SignatureError{Message: "notify signature verification failed", RequestID: requestID}
	}
	if err := c.validateAndClaimProtocolNonce("notify", timestamp, nonce, requestID); err != nil {
		return err
	}

	var envelope Envelope
	if err := json.Unmarshal(body, &envelope); err != nil {
		return CryptoError{Message: err.Error(), RequestID: requestID}
	}
	if strings.TrimSpace(envelope.EncryptedKey) == "" || strings.TrimSpace(envelope.BizContent) == "" {
		return CryptoError{Message: "notify envelope is incomplete", RequestID: requestID}
	}
	plain, err := DecryptEnvelope(c.config.MerchantPrivateKey, envelope)
	if err != nil {
		if cryptoErr, ok := err.(CryptoError); ok {
			cryptoErr.RequestID = requestID
			return cryptoErr
		}
		return err
	}
	if out == nil {
		return nil
	}
	if raw, ok := out.(*[]byte); ok {
		*raw = append((*raw)[:0], plain...)
		return nil
	}
	if err := json.Unmarshal(plain, out); err != nil {
		return CryptoError{Message: err.Error(), RequestID: requestID}
	}
	return nil
}
