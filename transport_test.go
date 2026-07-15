package yopay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type mockHTTPDoer struct {
	t           *testing.T
	check       func(*http.Request)
	statusCode  int
	body        string
	headers     http.Header
	err         error
	calledCount int
}

func (m *mockHTTPDoer) Do(req *http.Request) (*http.Response, error) {
	m.calledCount++
	if m.check != nil {
		m.check(req)
	}
	if m.err != nil {
		return nil, m.err
	}
	statusCode := m.statusCode
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	headers := m.headers
	if headers == nil {
		headers = http.Header{}
	}
	return &http.Response{
		StatusCode: statusCode,
		Header:     headers,
		Body:       io.NopCloser(strings.NewReader(m.body)),
	}, nil
}

type recordingLogger struct {
	entries []string
}

func (l *recordingLogger) Debugf(_ context.Context, format string, args ...any) {
	l.entries = append(l.entries, "debug:"+fmt.Sprintf(format, args...))
}
func (l *recordingLogger) Infof(_ context.Context, format string, args ...any) {
	l.entries = append(l.entries, "info:"+fmt.Sprintf(format, args...))
}
func (l *recordingLogger) Warnf(_ context.Context, format string, args ...any) {
	l.entries = append(l.entries, "warn:"+fmt.Sprintf(format, args...))
}
func (l *recordingLogger) Errorf(_ context.Context, format string, args ...any) {
	l.entries = append(l.entries, "error:"+fmt.Sprintf(format, args...))
}

func TestTransportSignedGET(t *testing.T) {
	query := url.Values{}
	query.Set("trade_no", "260703070001100100000001")
	query.Set("trade_type", "1")
	query.Set("signature", "drop")

	client := newTransportTestClient(t, func(req *http.Request) {
		if req.Method != http.MethodGet {
			t.Fatalf("method=%s", req.Method)
		}
		if req.URL.String() != "https://api.example.test/api/v1/open/pay/query?signature=drop&trade_no=260703070001100100000001&trade_type=1" {
			t.Fatalf("url=%s", req.URL.String())
		}
		assertSignedHeaders(t, req, http.MethodGet, "/api/v1/open/pay/query", "1783000000", "nonce-test", "request-test", []byte(CanonicalQuery(query)))
		if req.Header.Get("X-Access-Key") != "" || req.Header.Get("X-Secret-Key") != "" {
			t.Fatalf("legacy headers must not be sent: %v", req.Header)
		}
	})

	resp, err := client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", query, nil, "request-test")
	if err != nil {
		t.Fatalf("doSignedRequest failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(resp.Body) != `{"code":0}` || resp.RequestID != "request-test" {
		t.Fatalf("unexpected response: %+v body=%s", resp, resp.Body)
	}
}

func TestTransportOpenAPIPrefixAndRelativePath(t *testing.T) {
	client := newTransportTestClient(t, func(req *http.Request) {
		if req.URL.Path != "/openapi/pay/query" {
			t.Fatalf("path=%s", req.URL.Path)
		}
		assertSignedHeaders(t, req, http.MethodGet, "/openapi/pay/query", "1783000000", "nonce-test", "generated-request", []byte(""))
	})
	client.config.OpenAPIPrefix = "/openapi/"
	client.requestIDGenerator = func() string { return "generated-request" }

	resp, err := client.doSignedRequest(context.Background(), "get", "pay/query", nil, nil, "")
	if err != nil {
		t.Fatalf("doSignedRequest failed: %v", err)
	}
	if resp.RequestID != "generated-request" {
		t.Fatalf("request id=%s", resp.RequestID)
	}
}

func TestTransportSignedPOSTBodyAndContext(t *testing.T) {
	body := []byte(`{"biz_content":"cipher","encrypted_key":"key"}`)
	type contextKey struct{}
	ctx := context.WithValue(context.Background(), contextKey{}, "ctx-value")
	client := newTransportTestClient(t, func(req *http.Request) {
		if req.Context().Value(contextKey{}) != "ctx-value" {
			t.Fatalf("request context not propagated")
		}
		if req.Header.Get("Content-Type") != "application/json" || req.Header.Get("Accept") != "application/json" {
			t.Fatalf("unexpected content headers: %v", req.Header)
		}
		gotBody, _ := io.ReadAll(req.Body)
		if string(gotBody) != string(body) {
			t.Fatalf("body=%s", gotBody)
		}
		assertSignedHeaders(t, req, http.MethodPost, "/api/v1/open/pay/order", "1783000000", "nonce-test", "request-test", body)
	})

	if _, err := client.doSignedRequest(ctx, http.MethodPost, "/pay/order", nil, body, "request-test"); err != nil {
		t.Fatalf("doSignedRequest failed: %v", err)
	}
}

func TestTransportBodyLimitAndHTTPError(t *testing.T) {
	client := newTransportTestClient(t, nil)
	client.maxResponseBodyBytes = 8
	client.config.HTTPClient = &mockHTTPDoer{body: "0123456789", headers: http.Header{headerRequestID: []string{"resp-request"}}}

	resp, err := client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", nil, nil, "")
	if err == nil {
		t.Fatalf("expected body limit error")
	}
	if resp == nil || string(resp.Body) != "01234567" || resp.RequestID != "resp-request" {
		t.Fatalf("unexpected limited response: %+v", resp)
	}
	if httpErr, ok := err.(HTTPError); !ok || httpErr.RequestID != "resp-request" || httpErr.Body != "01234567" {
		t.Fatalf("unexpected error: %#v", err)
	}

	client.maxResponseBodyBytes = 1024
	client.config.HTTPClient = &mockHTTPDoer{statusCode: http.StatusBadGateway, body: "bad gateway"}
	resp, err = client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", nil, nil, "request-test")
	if err == nil {
		t.Fatalf("expected http error")
	}
	if resp == nil || resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestLogger(t *testing.T) {
	logger := &recordingLogger{}
	client := newTransportTestClient(t, nil)
	client.config.Logger = logger
	client.config.Debug = true

	if _, err := client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", nil, nil, "request-test"); err != nil {
		t.Fatalf("doSignedRequest failed: %v", err)
	}
	if len(logger.entries) == 0 {
		t.Fatalf("expected logger entries")
	}
	for _, entry := range logger.entries {
		if strings.Contains(entry, "biz_content") || strings.Contains(entry, "encrypted_key") || strings.Contains(entry, "secret") {
			t.Fatalf("logger entry contains sensitive content: %s", entry)
		}
	}

	client.config.Logger = noopLogger{}
	client.config.Debug = false
	if _, err := client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", nil, nil, "request-test"); err != nil {
		t.Fatalf("noop logger request failed: %v", err)
	}
}

func TestTransportRejectsInvalidBaseURLAndQueryInPath(t *testing.T) {
	client := newTransportTestClient(t, nil)
	client.config.BaseURL = "://bad"
	if _, err := client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", nil, nil, ""); err == nil {
		t.Fatalf("expected invalid base url error")
	}

	client = newTransportTestClient(t, nil)
	if _, err := client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query?a=1", nil, nil, ""); err == nil {
		t.Fatalf("expected query in path error")
	}

	for _, baseURL := range []string{
		"ftp://api.example.test",
		"https://user:pass@api.example.test",
		"https://api.example.test/base",
		"https://api.example.test?debug=1",
		"https://api.example.test#fragment",
	} {
		if _, err := NewClient(Config{BaseURL: baseURL, MchID: "MR", SecretKey: "key"}); err == nil {
			t.Fatalf("expected invalid base url %q", baseURL)
		}
	}

	client = newTransportTestClient(t, nil)
	for _, value := range []string{"/pay/../query", "/pay/query#fragment"} {
		if _, err := client.doSignedRequest(context.Background(), http.MethodGet, value, nil, nil, ""); err == nil {
			t.Fatalf("expected invalid relative path %q", value)
		}
	}
	client.config.OpenAPIPrefix = "/api/../open"
	if _, err := client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", nil, nil, ""); err == nil {
		t.Fatal("expected invalid open api prefix")
	}
}

func TestDefaultHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirected.Add(1)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	client, err := NewClient(Config{BaseURL: redirector.URL, MchID: "MR", SecretKey: "key"})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	_, err = client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", nil, nil, "redirect-request")
	if err == nil {
		t.Fatal("expected redirect response to be rejected")
	}
	var httpErr HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("unexpected redirect error: %#v", err)
	}
	if redirected.Load() != 0 {
		t.Fatal("signed request headers must not be sent to a redirect target")
	}
}

func TestTransportNetworkFailureUsesHTTPError(t *testing.T) {
	client := newTransportTestClient(t, nil)
	boom := errors.New("network unavailable")
	client.config.HTTPClient = &mockHTTPDoer{err: boom}
	_, err := client.doSignedRequest(context.Background(), http.MethodGet, "/pay/query", nil, nil, "request-test")
	var httpErr HTTPError
	if !errors.As(err, &httpErr) || httpErr.StatusCode != 0 || !errors.Is(err, boom) {
		t.Fatalf("unexpected network error: %#v", err)
	}
}

func newTransportTestClient(t *testing.T, check func(*http.Request)) *Client {
	t.Helper()
	mock := &mockHTTPDoer{t: t, check: check, body: `{"code":0}`}
	client, err := NewClient(Config{
		BaseURL:    "https://api.example.test",
		MchID:      "MR20260703000001",
		SecretKey:  "test-signing-key-001",
		HTTPClient: mock,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	client.now = func() time.Time { return time.Unix(1783000000, 0) }
	client.nonceGenerator = func() string { return "nonce-test" }
	return client
}

func assertSignedHeaders(t *testing.T, req *http.Request, method, signPath, timestamp, nonce, requestID string, canonicalPayload []byte) {
	t.Helper()
	if req.Header.Get(headerMchID) != "MR20260703000001" {
		t.Fatalf("mch id header=%s", req.Header.Get(headerMchID))
	}
	if req.Header.Get(headerTimestamp) != timestamp || req.Header.Get(headerNonce) != nonce || req.Header.Get(headerRequestID) != requestID {
		t.Fatalf("unexpected signing headers: %v", req.Header)
	}
	signText := BuildSignText(method, signPath, "MR20260703000001", timestamp, nonce, requestID, canonicalPayload)
	wantSignature := SignHMACSHA256("test-signing-key-001", signText)
	if req.Header.Get(headerSignature) != wantSignature {
		t.Fatalf("signature=%s, want %s signText=%q", req.Header.Get(headerSignature), wantSignature, signText)
	}
}
