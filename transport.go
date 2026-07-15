package yopay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	headerMchID     = "X-Mch-Id"
	headerTimestamp = "X-Timestamp"
	headerNonce     = "X-Nonce"
	headerSignature = "X-Signature"
	headerRequestID = "X-Request-Id"

	defaultMaxResponseBodyBytes int64 = 4 << 20
)

// HTTPDoer is implemented by *http.Client and compatible custom clients.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

type transportResponse struct {
	StatusCode        int
	Header            http.Header
	Body              []byte
	RequestID         string
	ExpectedRequestID string
	SignPath          string
}

func (c *Client) doSignedRequest(ctx context.Context, method, relativePath string, query url.Values, body []byte, requestID string) (*transportResponse, error) {
	if c == nil {
		return nil, ConfigError{Message: "client is nil"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return nil, ConfigError{Message: "http method is required"}
	}
	endpoint, signPath, err := c.buildEndpoint(relativePath, query)
	if err != nil {
		return nil, err
	}
	if requestID = strings.TrimSpace(requestID); requestID == "" {
		requestID = c.requestIDGenerator()
	}
	timestamp := strconv.FormatInt(c.now().Unix(), 10)
	nonce := c.nonceGenerator()
	canonicalPayload := canonicalPayloadForMethod(method, query, body)
	signText := BuildSignText(method, signPath, c.config.MchID, timestamp, nonce, requestID, canonicalPayload)
	signature := SignHMACSHA256(c.config.SecretKey, signText)

	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bodyReader)
	if err != nil {
		return nil, ConfigError{Message: err.Error()}
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set(headerMchID, c.config.MchID)
	req.Header.Set(headerTimestamp, timestamp)
	req.Header.Set(headerNonce, nonce)
	req.Header.Set(headerSignature, signature)
	req.Header.Set(headerRequestID, requestID)

	c.logDebug(ctx, "yopay request method=%s path=%s request_id=%s mch_id=%s", method, signPath, requestID, c.config.MchID)
	started := time.Now()
	resp, err := c.config.HTTPClient.Do(req)
	if err != nil {
		c.logWarn(ctx, "yopay request failed method=%s path=%s request_id=%s cost_ms=%d", method, signPath, requestID, time.Since(started).Milliseconds())
		return nil, HTTPError{StatusCode: 0, RequestID: requestID, Cause: err}
	}
	defer resp.Body.Close()

	respBody, readErr := readResponseBody(resp.Body, c.maxResponseBodyBytes)
	respRequestID := firstNonEmpty(resp.Header.Get(headerRequestID), requestID)
	transportResp := &transportResponse{
		StatusCode:        resp.StatusCode,
		Header:            resp.Header.Clone(),
		Body:              respBody,
		RequestID:         respRequestID,
		ExpectedRequestID: requestID,
		SignPath:          signPath,
	}
	if readErr != nil {
		return transportResp, HTTPError{StatusCode: resp.StatusCode, Body: string(respBody), RequestID: respRequestID}
	}
	c.logDebug(ctx, "yopay response method=%s path=%s request_id=%s http_status=%d cost_ms=%d", method, signPath, respRequestID, resp.StatusCode, time.Since(started).Milliseconds())
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return transportResp, HTTPError{StatusCode: resp.StatusCode, Body: string(respBody), RequestID: respRequestID}
	}
	return transportResp, nil
}

func (c *Client) buildEndpoint(relativePath string, query url.Values) (*url.URL, string, error) {
	if err := validateBaseURL(c.config.BaseURL); err != nil {
		return nil, "", ConfigError{Message: err.Error()}
	}
	if err := validateOpenAPIPathPrefix(c.config.OpenAPIPrefix); err != nil {
		return nil, "", ConfigError{Message: err.Error()}
	}
	if err := validateRelativePath(relativePath); err != nil {
		return nil, "", ConfigError{Message: err.Error()}
	}
	base, err := url.Parse(strings.TrimRight(c.config.BaseURL, "/"))
	if err != nil {
		return nil, "", ConfigError{Message: "base url is invalid"}
	}
	relativePath = normalizeRelativePath(relativePath)
	signPath := joinOpenAPIPath(c.config.OpenAPIPrefix, relativePath)
	endpoint := *base
	endpoint.Path = signPath
	endpoint.RawPath = ""
	if len(query) > 0 {
		endpoint.RawQuery = query.Encode()
	}
	return &endpoint, signPath, nil
}

func canonicalPayloadForMethod(method string, query url.Values, body []byte) []byte {
	if strings.EqualFold(method, http.MethodGet) {
		return []byte(CanonicalQuery(query))
	}
	if len(body) == 0 {
		return []byte("{}")
	}
	return body
}

func normalizeRelativePath(relativePath string) string {
	relativePath = strings.TrimSpace(relativePath)
	if !strings.HasPrefix(relativePath, "/") {
		relativePath = "/" + relativePath
	}
	parts := make([]string, 0)
	for _, part := range strings.Split(relativePath, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return "/" + strings.Join(parts, "/")
}

func joinOpenAPIPath(prefix, relativePath string) string {
	prefix = normalizePathPrefix(prefix)
	relativePath = normalizeRelativePath(relativePath)
	if prefix == "" {
		return relativePath
	}
	return prefix + relativePath
}

func readResponseBody(body io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxResponseBodyBytes
	}
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return data, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], fmt.Errorf("response body exceeds %d bytes", maxBytes)
	}
	return data, nil
}

func validateBaseURL(raw string) error {
	value := strings.TrimSpace(raw)
	parsed, err := url.Parse(value)
	if err != nil || parsed == nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("base url must include an http or https scheme and host")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("base url must not include credentials, query, or fragment")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return fmt.Errorf("base url must not include a path")
	}
	return nil
}

func validateOpenAPIPathPrefix(prefix string) error {
	prefix = strings.TrimSpace(prefix)
	if strings.Contains(prefix, "?") || strings.Contains(prefix, "#") {
		return fmt.Errorf("open api prefix must not include query or fragment")
	}
	for _, segment := range strings.Split(prefix, "/") {
		if segment == ".." {
			return fmt.Errorf("open api prefix must not contain parent segments")
		}
	}
	return nil
}

func validateRelativePath(relativePath string) error {
	relativePath = strings.TrimSpace(relativePath)
	if relativePath == "" || relativePath == "/" {
		return fmt.Errorf("relative path must be a non-empty path")
	}
	if strings.Contains(relativePath, "?") || strings.Contains(relativePath, "#") {
		return fmt.Errorf("relative path must not include query or fragment")
	}
	for _, segment := range strings.Split(relativePath, "/") {
		if segment == ".." {
			return fmt.Errorf("relative path must not contain parent segments")
		}
	}
	return nil
}

func generateNonce() string {
	return randomHex(16)
}

func generateRequestID() string {
	return "req_" + randomHex(16)
}

func randomHex(size int) string {
	buf := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(buf)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func (c *Client) logDebug(ctx context.Context, format string, args ...any) {
	if c != nil && c.config.Debug && c.config.Logger != nil {
		c.config.Logger.Debugf(ctx, format, args...)
	}
}

func (c *Client) logWarn(ctx context.Context, format string, args ...any) {
	if c != nil && c.config.Debug && c.config.Logger != nil {
		c.config.Logger.Warnf(ctx, format, args...)
	}
}
