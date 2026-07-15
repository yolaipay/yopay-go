package yopay

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

type postResponsePayload struct {
	TradeNo         string `json:"trade_no"`
	MerchantOrderNo string `json:"merchant_order_no"`
	Status          int    `json:"status"`
}

func TestEncryptPost(t *testing.T) {
	platformPrivate, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)

	client := newPostTestClient(t, platformPublic, merchantPrivate, func(req *http.Request) {
		if req.Method != http.MethodPost || req.URL.Path != "/api/v1/open/pay/order" {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL.Path)
		}
		body, _ := io.ReadAll(req.Body)
		var envelope Envelope
		if err := json.Unmarshal(body, &envelope); err != nil {
			t.Fatalf("request body is not envelope json: %s err=%v", body, err)
		}
		if envelope.EncryptedKey == "" || envelope.BizContent == "" {
			t.Fatalf("request envelope incomplete: %+v", envelope)
		}
		plain, err := DecryptEnvelope(platformPrivate, envelope)
		if err != nil {
			t.Fatalf("decrypt request envelope failed: %v", err)
		}
		wantPlain := `{"amount":"100.000","merchant_order_no":"MO-001"}`
		if string(plain) != wantPlain {
			t.Fatalf("plain=%s, want %s", plain, wantPlain)
		}
		assertSignedHeaders(t, req, http.MethodPost, "/api/v1/open/pay/order", "1783000000", "nonce-test", "generated-request", body)
	}, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, postResponsePayload{
			TradeNo:         "260703070001100100000001",
			MerchantOrderNo: "MO-001",
			Status:          1,
		}, "1783000002", "resp-nonce")
	})

	var out postResponsePayload
	if err := client.EncryptPost(context.Background(), "/pay/order", map[string]any{"merchant_order_no": "MO-001", "amount": "100.000"}, &out); err != nil {
		t.Fatalf("EncryptPost failed: %v", err)
	}
	if out.TradeNo != "260703070001100100000001" || out.MerchantOrderNo != "MO-001" || out.Status != 1 {
		t.Fatalf("unexpected decoded response: %+v", out)
	}
}

func TestDecryptPostResponse(t *testing.T) {
	_, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, nil, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, map[string]any{"ok": true}, "1783000002", "resp-nonce")
	})

	var raw []byte
	if err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2607"}, &raw); err != nil {
		t.Fatalf("EncryptPost failed: %v", err)
	}
	if string(raw) != `{"ok":true}` {
		t.Fatalf("raw=%s", raw)
	}
}

func TestDecryptPostResponseRejectsBadSignature(t *testing.T) {
	_, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, nil, func(req *http.Request) *http.Response {
		resp := encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, map[string]any{"ok": true}, "1783000002", "resp-nonce")
		resp.Header.Set(headerSignature, strings.Repeat("0", 64))
		return resp
	})

	var out map[string]any
	err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2607"}, &out)
	if err == nil {
		t.Fatalf("expected bad signature error")
	}
	if _, ok := err.(SignatureError); !ok {
		t.Fatalf("error=%T %[1]v, want SignatureError", err)
	}
}

func TestDecryptPostResponseRejectsMismatchedRequestReplayAndExpiredHeaders(t *testing.T) {
	_, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, nil, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "wrong-request", merchantPublic, map[string]any{"ok": true}, "1783000002", "resp-nonce")
	})
	var out map[string]any
	if err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2607"}, &out); err == nil {
		t.Fatal("expected mismatched response request id to be rejected")
	}

	client = newPostTestClient(t, platformPublic, merchantPrivate, nil, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, map[string]any{"ok": true}, "1783000002", "replay-nonce")
	})
	if err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2607"}, &out); err != nil {
		t.Fatalf("first response failed: %v", err)
	}
	if err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2608"}, &out); err == nil {
		t.Fatal("expected replayed response nonce to be rejected")
	}

	client = newPostTestClient(t, platformPublic, merchantPrivate, nil, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, map[string]any{"ok": true}, "1782999000", "stale-nonce")
	})
	if err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2607"}, &out); err == nil {
		t.Fatal("expected stale response timestamp to be rejected")
	}
}

func TestDecryptPostResponseRejectsWrongMerchantID(t *testing.T) {
	_, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, nil, func(req *http.Request) *http.Response {
		resp := encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, map[string]any{"ok": true}, "1783000002", "merchant-nonce")
		resp.Header.Set(headerMchID, "MR-WRONG")
		return resp
	})
	var out map[string]any
	if err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2607"}, &out); err == nil {
		t.Fatal("expected wrong response merchant id to be rejected")
	}
}

func TestDecryptPostResponseRejectsWrongPrivateKey(t *testing.T) {
	_, platformPublic := generateRSAKeyPairPEM(t)
	wrongMerchantPrivate, _ := generateRSAKeyPairPEM(t)
	_, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, wrongMerchantPrivate, nil, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, map[string]any{"ok": true}, "1783000002", "resp-nonce")
	})

	var out map[string]any
	err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2607"}, &out)
	if err == nil {
		t.Fatalf("expected wrong private key error")
	}
	if _, ok := err.(CryptoError); !ok {
		t.Fatalf("error=%T %[1]v, want CryptoError", err)
	}
}

func TestPostAPIError(t *testing.T) {
	_, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, _ := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, nil, func(req *http.Request) *http.Response {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{headerRequestID: []string{"api-error-request"}},
			Body:       io.NopCloser(strings.NewReader(`{"code":11015,"msg":"Open API 请求体必须是加密信封","data":null}`)),
		}
	})

	var out map[string]any
	err := client.EncryptPost(context.Background(), "/pay/close", map[string]string{"trade_no": "2607"}, &out)
	if err == nil {
		t.Fatalf("expected api error")
	}
	apiErr, ok := err.(APIError)
	if !ok {
		t.Fatalf("error=%T %[1]v, want APIError", err)
	}
	if apiErr.Code != 11015 || apiErr.Message != "Open API 请求体必须是加密信封" || apiErr.RequestID != "api-error-request" {
		t.Fatalf("unexpected api error: %+v", apiErr)
	}
}

func TestSignGet(t *testing.T) {
	client := newGetTestClient(t, func(req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != "/api/v1/open/pay/query" {
			t.Fatalf("unexpected request: %s %s", req.Method, req.URL.Path)
		}
		canonical := []byte("merchant_order_no=MO-001&trade_no=2607")
		assertSignedHeaders(t, req, http.MethodGet, "/api/v1/open/pay/query", "1783000000", "nonce-test", "generated-request", canonical)
	})
	query := mapQuery(t, struct {
		TradeNo         string `form:"trade_no,optional"`
		MerchantOrderNo string `form:"merchant_order_no,optional"`
	}{TradeNo: "2607", MerchantOrderNo: "MO-001"})

	var out postResponsePayload
	if err := client.SignGet(context.Background(), "/pay/query", query, &out); err != nil {
		t.Fatalf("SignGet failed: %v", err)
	}
	if out.TradeNo != "2607" || out.MerchantOrderNo != "MO-001" || out.Status != 2 {
		t.Fatalf("unexpected response: %+v", out)
	}
}

func TestSignGetCodeRespParsing(t *testing.T) {
	client := newGetTestClient(t, nil)
	var raw []byte
	if err := client.SignGet(context.Background(), "/pay/query", nil, &raw); err != nil {
		t.Fatalf("SignGet failed: %v", err)
	}
	if string(raw) != `{"merchant_order_no":"MO-001","status":2,"trade_no":"2607"}` {
		t.Fatalf("raw=%s", raw)
	}
}

func TestSignGetAPIError(t *testing.T) {
	client := newGetTestClient(t, nil)
	client.config.HTTPClient = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{headerRequestID: []string{"get-api-error"}},
			Body:       io.NopCloser(strings.NewReader(`{"code":-1,"msg":"交易订单不存在","data":null}`)),
		}, nil
	})
	err := client.SignGet(context.Background(), "/pay/query", nil, nil)
	if err == nil {
		t.Fatalf("expected api error")
	}
	apiErr, ok := err.(APIError)
	if !ok {
		t.Fatalf("error=%T %[1]v, want APIError", err)
	}
	if apiErr.Code != -1 || apiErr.Message != "交易订单不存在" || apiErr.RequestID != "get-api-error" {
		t.Fatalf("unexpected api error: %+v", apiErr)
	}
}

func TestQueryValuesFromStruct(t *testing.T) {
	page := 2
	values, err := valuesFromStruct(struct {
		TradeNo   string `form:"trade_no,optional"`
		Page      *int   `form:"page,optional"`
		PageSize  int    `form:"page_size,optional"`
		SkipEmpty string `form:"skip_empty,optional"`
	}{TradeNo: "2607", Page: &page, PageSize: 20})
	if err != nil {
		t.Fatalf("valuesFromStruct failed: %v", err)
	}
	if got := CanonicalQuery(values); got != "page=2&page_size=20&trade_no=2607" {
		t.Fatalf("canonical query=%q", got)
	}
}

func TestOrder(t *testing.T) {
	platformPrivate, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, func(req *http.Request) {
		if req.URL.Path != "/api/v1/open/pay/order" {
			t.Fatalf("path=%s", req.URL.Path)
		}
		body, _ := io.ReadAll(req.Body)
		var envelope Envelope
		if err := json.Unmarshal(body, &envelope); err != nil {
			t.Fatalf("request body is not envelope: %v", err)
		}
		plain, err := DecryptEnvelope(platformPrivate, envelope)
		if err != nil {
			t.Fatalf("decrypt request failed: %v", err)
		}
		if strings.Contains(string(plain), "provider_id") {
			t.Fatalf("payin payload must not contain provider_id: %s", plain)
		}
		if !strings.Contains(string(plain), `"amount":"100.000"`) || !strings.Contains(string(plain), `"payer"`) {
			t.Fatalf("unexpected payin payload: %s", plain)
		}
	}, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, OrderResponse{TradeNo: "T-PAYIN", MerchantOrderNo: "MO-PAYIN", Status: 1}, "1783000002", "resp-nonce")
	})

	resp, err := client.Order(context.Background(), OrderRequest{
		MerchantOrderNo: "MO-PAYIN",
		Amount:          "100.000",
		CurrencyCode:    "USD",
		Scene:           "qr",
		Payer: Payer{
			MerchantUserID: "U-001",
			AccountType:    3,
			AccountNo:      "openid-001",
		},
	})
	if err != nil {
		t.Fatalf("Order failed: %v", err)
	}
	if resp.TradeNo != "T-PAYIN" || resp.MerchantOrderNo != "MO-PAYIN" || resp.Status != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestRefund(t *testing.T) {
	platformPrivate, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, func(req *http.Request) {
		if req.URL.Path != "/api/v1/open/pay/refund" {
			t.Fatalf("path=%s", req.URL.Path)
		}
		body, _ := io.ReadAll(req.Body)
		var envelope Envelope
		_ = json.Unmarshal(body, &envelope)
		plain, err := DecryptEnvelope(platformPrivate, envelope)
		if err != nil {
			t.Fatalf("decrypt request failed: %v", err)
		}
		if strings.Contains(string(plain), "provider_id") || !strings.Contains(string(plain), `"origin_trade_no":"T-ORIGIN"`) {
			t.Fatalf("unexpected refund payload: %s", plain)
		}
	}, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, OrderResponse{TradeNo: "T-REFUND", MerchantOrderNo: "MO-REFUND", TradeType: 3}, "1783000002", "resp-nonce")
	})

	resp, err := client.Refund(context.Background(), RefundRequest{OriginTradeNo: "T-ORIGIN", MerchantOrderNo: "MO-REFUND", Amount: "10.000"})
	if err != nil {
		t.Fatalf("Refund failed: %v", err)
	}
	if resp.TradeNo != "T-REFUND" || resp.TradeType != 3 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestCloseOrder(t *testing.T) {
	platformPrivate, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, func(req *http.Request) {
		if req.URL.Path != "/api/v1/open/pay/close" {
			t.Fatalf("path=%s", req.URL.Path)
		}
		body, _ := io.ReadAll(req.Body)
		var envelope Envelope
		_ = json.Unmarshal(body, &envelope)
		plain, err := DecryptEnvelope(platformPrivate, envelope)
		if err != nil {
			t.Fatalf("decrypt request failed: %v", err)
		}
		if !strings.Contains(string(plain), `"trade_no":"T-CLOSE"`) {
			t.Fatalf("unexpected close payload: %s", plain)
		}
	}, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, OrderResponse{TradeNo: "T-CLOSE", Status: 4}, "1783000002", "resp-nonce")
	})

	resp, err := client.CloseOrder(context.Background(), CloseOrderRequest{TradeNo: "T-CLOSE", TradeType: 1})
	if err != nil {
		t.Fatalf("CloseOrder failed: %v", err)
	}
	if resp.TradeNo != "T-CLOSE" || resp.Status != 4 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestQueryOrder(t *testing.T) {
	client := newGetTestClient(t, func(req *http.Request) {
		if req.URL.Path != "/api/v1/open/pay/query" {
			t.Fatalf("path=%s", req.URL.Path)
		}
		canonical := []byte("merchant_order_no=MO-QUERY&trade_no=T-QUERY&trade_type=1")
		assertSignedHeaders(t, req, http.MethodGet, "/api/v1/open/pay/query", "1783000000", "nonce-test", "generated-request", canonical)
	})

	resp, err := client.QueryOrder(context.Background(), QueryOrderRequest{TradeNo: "T-QUERY", MerchantOrderNo: "MO-QUERY", TradeType: 1})
	if err != nil {
		t.Fatalf("QueryOrder failed: %v", err)
	}
	if resp.TradeNo != "2607" || resp.MerchantOrderNo != "MO-001" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestS6TypesDoNotExposeProviderID(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeOf(OrderRequest{}),
		reflect.TypeOf(RefundRequest{}),
		reflect.TypeOf(CloseOrderRequest{}),
		reflect.TypeOf(QueryOrderRequest{}),
	} {
		if hasJSONField(typ, "provider_id") {
			t.Fatalf("%s exposes provider_id", typ.Name())
		}
	}
}

func TestWithdraw(t *testing.T) {
	platformPrivate, platformPublic := generateRSAKeyPairPEM(t)
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newPostTestClient(t, platformPublic, merchantPrivate, func(req *http.Request) {
		if req.URL.Path != "/api/v1/open/pay/payout" {
			t.Fatalf("path=%s", req.URL.Path)
		}
		body, _ := io.ReadAll(req.Body)
		var envelope Envelope
		if err := json.Unmarshal(body, &envelope); err != nil {
			t.Fatalf("request body is not envelope: %v", err)
		}
		plain, err := DecryptEnvelope(platformPrivate, envelope)
		if err != nil {
			t.Fatalf("decrypt request failed: %v", err)
		}
		text := string(plain)
		if strings.Contains(text, "provider_id") {
			t.Fatalf("payout payload must not contain provider_id: %s", text)
		}
		if !strings.Contains(text, `"account_no":"6222000000000000000"`) || !strings.Contains(text, `"identity_no":"ID-001"`) {
			t.Fatalf("unexpected payout payload: %s", text)
		}
	}, func(req *http.Request) *http.Response {
		return encryptedPostResponse(t, req.URL.Path, "generated-request", merchantPublic, OrderResponse{TradeNo: "T-PAYOUT", MerchantOrderNo: "MO-PAYOUT", TradeType: 2}, "1783000002", "resp-nonce")
	})

	resp, err := client.Withdraw(context.Background(), WithdrawRequest{
		MerchantOrderNo: "MO-PAYOUT",
		Amount:          "30.000",
		CurrencyCode:    "USD",
		Payee: WithdrawPayee{
			AccountType:    1,
			AccountName:    "Alice",
			AccountNo:      "6222000000000000000",
			MerchantUserID: "U-PAYEE",
			IdentityNo:     "ID-001",
			Phone:          "13800000000",
		},
	})
	if err != nil {
		t.Fatalf("Withdraw failed: %v", err)
	}
	if resp.TradeNo != "T-PAYOUT" || resp.MerchantOrderNo != "MO-PAYOUT" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestQueryWithdraw(t *testing.T) {
	client := newGetTestClient(t, func(req *http.Request) {
		if req.URL.Path != "/api/v1/open/pay/withdrawQuery" {
			t.Fatalf("path=%s", req.URL.Path)
		}
		canonical := []byte("merchant_order_no=MO-PAYOUT&provider_order_no=PO-001&trade_no=T-PAYOUT")
		assertSignedHeaders(t, req, http.MethodGet, "/api/v1/open/pay/withdrawQuery", "1783000000", "nonce-test", "generated-request", canonical)
	})

	resp, err := client.QueryWithdraw(context.Background(), QueryWithdrawRequest{TradeNo: "T-PAYOUT", MerchantOrderNo: "MO-PAYOUT", ProviderOrderNo: "PO-001"})
	if err != nil {
		t.Fatalf("QueryWithdraw failed: %v", err)
	}
	if resp.TradeNo != "2607" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestBills(t *testing.T) {
	client, err := NewClient(Config{
		BaseURL:   "https://api.example.test",
		MchID:     "MR20260703000001",
		SecretKey: "test-signing-key-001",
		HTTPClient: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path != "/api/v1/open/bill/list" {
				t.Fatalf("path=%s", req.URL.Path)
			}
			canonical := []byte("currency_code=USD&page=1&page_size=20&source_biz_no=T-PAYOUT")
			assertSignedHeaders(t, req, http.MethodGet, "/api/v1/open/bill/list", "1783000000", "nonce-test", "generated-request", canonical)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{headerRequestID: []string{"generated-request"}},
				Body:       io.NopCloser(strings.NewReader(`{"code":0,"msg":"成功","data":{"total":1,"page":1,"page_size":20,"list":[{"account_transaction_id":"BILL-001","source_biz_no":"T-PAYOUT","amount":"30.000","currency_code":"USD"}]}}`)),
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	client.now = func() time.Time { return time.Unix(1783000000, 0) }
	client.nonceGenerator = func() string { return "nonce-test" }
	client.requestIDGenerator = func() string { return "generated-request" }

	resp, err := client.Bills(context.Background(), BillsRequest{Page: 1, PageSize: 20, SourceBizNo: "T-PAYOUT", CurrencyCode: "USD"})
	if err != nil {
		t.Fatalf("Bills failed: %v", err)
	}
	if resp.Total != 1 || len(resp.List) != 1 || resp.List[0].AccountTransactionID != "BILL-001" {
		t.Fatalf("unexpected bill response: %+v", resp)
	}
}

func TestS7TypesDoNotExposeProviderOrInternalIDs(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeOf(WithdrawRequest{}),
		reflect.TypeOf(QueryWithdrawRequest{}),
		reflect.TypeOf(BillsRequest{}),
		reflect.TypeOf(BillItem{}),
	} {
		for _, field := range []string{"provider_id", "wallet_account_id", "source_id"} {
			if hasJSONField(typ, field) {
				t.Fatalf("%s exposes %s", typ.Name(), field)
			}
		}
	}
}

func newPostTestClient(t *testing.T, platformPublicKey, merchantPrivateKey string, check func(*http.Request), responder func(*http.Request) *http.Response) *Client {
	t.Helper()
	client, err := NewClient(Config{
		BaseURL:            "https://api.example.test",
		MchID:              "MR20260703000001",
		SecretKey:          "test-signing-key-001",
		PlatformPublicKey:  platformPublicKey,
		MerchantPrivateKey: merchantPrivateKey,
		HTTPClient: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if check != nil {
				check(req)
			}
			if responder != nil {
				return responder(req), nil
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"code":0}`))}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	client.now = func() time.Time { return time.Unix(1783000000, 0) }
	client.nonceGenerator = func() string { return "nonce-test" }
	client.requestIDGenerator = func() string { return "generated-request" }
	return client
}

func newGetTestClient(t *testing.T, check func(*http.Request)) *Client {
	t.Helper()
	client, err := NewClient(Config{
		BaseURL:   "https://api.example.test",
		MchID:     "MR20260703000001",
		SecretKey: "test-signing-key-001",
		HTTPClient: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if check != nil {
				check(req)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{headerRequestID: []string{"generated-request"}},
				Body:       io.NopCloser(strings.NewReader(`{"code":0,"msg":"成功","data":{"merchant_order_no":"MO-001","status":2,"trade_no":"2607"}}`)),
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	client.now = func() time.Time { return time.Unix(1783000000, 0) }
	client.nonceGenerator = func() string { return "nonce-test" }
	client.requestIDGenerator = func() string { return "generated-request" }
	return client
}

func mapQuery(t *testing.T, query any) mapValues {
	t.Helper()
	values, err := valuesFromStruct(query)
	if err != nil {
		t.Fatalf("valuesFromStruct failed: %v", err)
	}
	return values
}

type mapValues = map[string][]string

func hasJSONField(typ reflect.Type, name string) bool {
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		jsonName := strings.Split(field.Tag.Get("json"), ",")[0]
		formName := strings.Split(field.Tag.Get("form"), ",")[0]
		if jsonName == name || formName == name {
			return true
		}
		if field.Type.Kind() == reflect.Struct && hasJSONField(field.Type, name) {
			return true
		}
	}
	return false
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) Do(req *http.Request) (*http.Response, error) {
	return f(req)
}

func encryptedPostResponse(t *testing.T, path string, requestID string, merchantPublicKey string, payload any, timestamp string, nonce string) *http.Response {
	t.Helper()
	plain, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonical response payload failed: %v", err)
	}
	envelope, err := EncryptEnvelope(merchantPublicKey, plain)
	if err != nil {
		t.Fatalf("encrypt response envelope failed: %v", err)
	}
	body, err := CanonicalJSON(map[string]any{"code": 0, "msg": "成功", "data": envelope})
	if err != nil {
		t.Fatalf("canonical response body failed: %v", err)
	}
	signText := BuildSignText(http.MethodPost, path, "MR20260703000001", timestamp, nonce, requestID, body)
	signature := SignHMACSHA256("test-signing-key-001", signText)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			headerMchID:     []string{"MR20260703000001"},
			headerTimestamp: []string{timestamp},
			headerNonce:     []string{nonce},
			headerSignature: []string{signature},
			headerRequestID: []string{requestID},
		},
		Body: io.NopCloser(strings.NewReader(string(body))),
	}
}
