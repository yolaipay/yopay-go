package yopay

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client is the YoPay Open API client.
type Client struct {
	config               Config
	now                  func() time.Time
	nonceGenerator       func() string
	requestIDGenerator   func() string
	maxResponseBodyBytes int64
}

// NewClient creates a Client with default Open API prefix, HTTP client, and logger.
func NewClient(config Config) (*Client, error) {
	config = config.withDefaults()
	if config.BaseURL == "" {
		return nil, ConfigError{Message: "base url is required"}
	}
	if err := validateBaseURL(config.BaseURL); err != nil {
		return nil, ConfigError{Message: err.Error()}
	}
	if err := validateOpenAPIPathPrefix(config.OpenAPIPrefix); err != nil {
		return nil, ConfigError{Message: err.Error()}
	}
	if config.MchID == "" {
		return nil, ConfigError{Message: "mch id is required"}
	}
	return &Client{
		config:               config,
		now:                  time.Now,
		nonceGenerator:       generateNonce,
		requestIDGenerator:   generateRequestID,
		maxResponseBodyBytes: defaultMaxResponseBodyBytes,
	}, nil
}

// Config returns a copy of the effective client configuration.
func (c *Client) Config() Config {
	if c == nil {
		return Config{}
	}
	return c.config
}

// Order creates a pay-in order.
func (c *Client) Order(ctx context.Context, req OrderRequest) (*OrderResponse, error) {
	var out OrderResponse
	if err := c.EncryptPost(ctx, "/pay/order", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Refund creates a refund order.
func (c *Client) Refund(ctx context.Context, req RefundRequest) (*OrderResponse, error) {
	var out OrderResponse
	if err := c.EncryptPost(ctx, "/pay/refund", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CloseOrder closes a pay order.
func (c *Client) CloseOrder(ctx context.Context, req CloseOrderRequest) (*OrderResponse, error) {
	var out OrderResponse
	if err := c.EncryptPost(ctx, "/pay/close", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// QueryOrder queries a pay-in or refund order.
func (c *Client) QueryOrder(ctx context.Context, req QueryOrderRequest) (*OrderResponse, error) {
	query, err := valuesFromStruct(req)
	if err != nil {
		return nil, err
	}
	var out OrderResponse
	if err := c.SignGet(ctx, "/pay/query", query, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Withdraw creates a withdraw order.
func (c *Client) Withdraw(ctx context.Context, req WithdrawRequest) (*OrderResponse, error) {
	var out OrderResponse
	if err := c.EncryptPost(ctx, "/pay/payout", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// QueryWithdraw queries a withdraw order.
func (c *Client) QueryWithdraw(ctx context.Context, req QueryWithdrawRequest) (*OrderResponse, error) {
	query, err := valuesFromStruct(req)
	if err != nil {
		return nil, err
	}
	var out OrderResponse
	if err := c.SignGet(ctx, "/pay/withdrawQuery", query, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Bills queries merchant-visible bill entries.
func (c *Client) Bills(ctx context.Context, req BillsRequest) (*BillsResponse, error) {
	query, err := valuesFromStruct(req)
	if err != nil {
		return nil, err
	}
	var out BillsResponse
	if err := c.SignGet(ctx, "/bill/list", query, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EncryptPost sends an encrypted Open API POST request and decrypts a successful response into out.
func (c *Client) EncryptPost(ctx context.Context, relativePath string, payload any, out any) error {
	if c == nil {
		return ConfigError{Message: "client is nil"}
	}
	if strings.TrimSpace(c.config.SecretKey) == "" {
		return ConfigError{Message: "secret key is required"}
	}
	if strings.TrimSpace(c.config.PlatformPublicKey) == "" {
		return ConfigError{Message: "platform public key is required"}
	}
	if strings.TrimSpace(c.config.MerchantPrivateKey) == "" {
		return ConfigError{Message: "merchant private key is required"}
	}

	bizPayload, err := CanonicalJSON(payload)
	if err != nil {
		return CryptoError{Message: err.Error()}
	}
	envelope, err := EncryptEnvelope(c.config.PlatformPublicKey, bizPayload)
	if err != nil {
		return err
	}
	body, err := CanonicalJSON(envelope)
	if err != nil {
		return CryptoError{Message: err.Error()}
	}

	resp, err := c.doSignedRequest(ctx, http.MethodPost, relativePath, nil, body, "")
	if err != nil {
		return err
	}
	return c.decodeEncryptedPostResponse(resp, out)
}

// SignGet sends a signed Open API GET request and decodes the standard response into out.
func (c *Client) SignGet(ctx context.Context, relativePath string, query url.Values, out any) error {
	if c == nil {
		return ConfigError{Message: "client is nil"}
	}
	if strings.TrimSpace(c.config.SecretKey) == "" {
		return ConfigError{Message: "secret key is required"}
	}
	resp, err := c.doSignedRequest(ctx, http.MethodGet, relativePath, query, nil, "")
	if err != nil {
		return err
	}
	return decodeCodeResponse(resp, out)
}

type codeResponse struct {
	Code    int             `json:"code"`
	Msg     string          `json:"msg"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func (r codeResponse) message() string {
	if strings.TrimSpace(r.Msg) != "" {
		return strings.TrimSpace(r.Msg)
	}
	return strings.TrimSpace(r.Message)
}

func decodeCodeResponse(resp *transportResponse, out any) error {
	if resp == nil {
		return HTTPError{StatusCode: 0}
	}
	var outer codeResponse
	if err := json.Unmarshal(resp.Body, &outer); err != nil {
		return HTTPError{StatusCode: resp.StatusCode, Body: string(resp.Body), RequestID: resp.RequestID}
	}
	if outer.Code != 0 {
		return APIError{Code: outer.Code, Message: outer.message(), RequestID: resp.RequestID}
	}
	if out == nil || len(outer.Data) == 0 || string(outer.Data) == "null" {
		return nil
	}
	if raw, ok := out.(*[]byte); ok {
		*raw = append((*raw)[:0], outer.Data...)
		return nil
	}
	if err := json.Unmarshal(outer.Data, out); err != nil {
		return APIError{Code: outer.Code, Message: err.Error(), RequestID: resp.RequestID}
	}
	return nil
}

func (c *Client) decodeEncryptedPostResponse(resp *transportResponse, out any) error {
	if resp == nil {
		return HTTPError{StatusCode: 0}
	}
	var outer codeResponse
	if err := json.Unmarshal(resp.Body, &outer); err != nil {
		return HTTPError{StatusCode: resp.StatusCode, Body: string(resp.Body), RequestID: resp.RequestID}
	}
	if outer.Code != 0 {
		return APIError{Code: outer.Code, Message: outer.message(), RequestID: resp.RequestID}
	}
	if err := c.verifyResponseSignature(http.MethodPost, resp); err != nil {
		return err
	}
	var envelope Envelope
	if len(outer.Data) == 0 || string(outer.Data) == "null" {
		return CryptoError{Message: "encrypted response data is empty", RequestID: resp.RequestID}
	}
	if err := json.Unmarshal(outer.Data, &envelope); err != nil {
		return CryptoError{Message: err.Error(), RequestID: resp.RequestID}
	}
	if strings.TrimSpace(envelope.EncryptedKey) == "" || strings.TrimSpace(envelope.BizContent) == "" {
		return CryptoError{Message: "encrypted response envelope is incomplete", RequestID: resp.RequestID}
	}
	plain, err := DecryptEnvelope(c.config.MerchantPrivateKey, envelope)
	if err != nil {
		if cryptoErr, ok := err.(CryptoError); ok {
			cryptoErr.RequestID = resp.RequestID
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
		return CryptoError{Message: err.Error(), RequestID: resp.RequestID}
	}
	return nil
}

func (c *Client) verifyResponseSignature(method string, resp *transportResponse) error {
	timestamp := strings.TrimSpace(resp.Header.Get(headerTimestamp))
	nonce := strings.TrimSpace(resp.Header.Get(headerNonce))
	signature := strings.TrimSpace(resp.Header.Get(headerSignature))
	responseRequestID := strings.TrimSpace(resp.Header.Get(headerRequestID))
	mchID := strings.TrimSpace(resp.Header.Get(headerMchID))
	if timestamp == "" || nonce == "" || signature == "" || responseRequestID == "" || mchID == "" {
		return SignatureError{Message: "response signature headers are required", RequestID: resp.RequestID}
	}
	if mchID != c.config.MchID {
		return SignatureError{Message: "response merchant id does not match client configuration", RequestID: resp.RequestID}
	}
	if responseRequestID != resp.ExpectedRequestID {
		return SignatureError{Message: "response request id does not match the request", RequestID: resp.RequestID}
	}
	canonicalBody, err := CanonicalJSON(resp.Body)
	if err != nil {
		return SignatureError{Message: "response body is not canonical json", RequestID: resp.RequestID}
	}
	signText := BuildSignText(method, resp.SignPath, c.config.MchID, timestamp, nonce, responseRequestID, canonicalBody)
	if !VerifyHMACSHA256(c.config.SecretKey, signText, signature) {
		return SignatureError{Message: "response signature verification failed", RequestID: resp.RequestID}
	}
	if err := c.validateAndClaimProtocolNonce("response", timestamp, nonce, resp.RequestID); err != nil {
		return err
	}
	return nil
}
