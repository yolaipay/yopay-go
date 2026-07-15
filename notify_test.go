package yopay

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestVerifyAndDecryptNotify(t *testing.T) {
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newNotifyTestClient(t, merchantPrivate)
	body, headers := buildNotifyRequest(t, merchantPublic, "/merchant/pay/notify", PayNotify{
		NotifyType:      "payin.success",
		TradeNo:         "T-NOTIFY",
		MerchantOrderNo: "MO-NOTIFY",
		TradeType:       1,
		Status:          2,
		StatusLabel:     "成功",
		Amount:          "20.000",
		CurrencyCode:    "USD",
	}, "1783000100", "notify-nonce")

	var out PayNotify
	if err := client.VerifyAndDecryptNotify("/merchant/pay/notify", headers, body, &out); err != nil {
		t.Fatalf("VerifyAndDecryptNotify failed: %v", err)
	}
	if out.NotifyType != "payin.success" || out.TradeNo != "T-NOTIFY" || out.Status != 2 {
		t.Fatalf("unexpected notify: %+v", out)
	}
}

func TestVerifyAndDecryptNotifyRejectsWrongSignature(t *testing.T) {
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newNotifyTestClient(t, merchantPrivate)
	body, headers := buildNotifyRequest(t, merchantPublic, "/merchant/pay/notify", PayNotify{TradeNo: "T-NOTIFY"}, "1783000100", "notify-nonce")
	headers.Set(headerSignature, strings.Repeat("0", 64))

	err := client.VerifyAndDecryptNotify("/merchant/pay/notify", headers, body, &PayNotify{})
	if err == nil {
		t.Fatalf("expected signature error")
	}
	if _, ok := err.(SignatureError); !ok {
		t.Fatalf("error=%T %[1]v, want SignatureError", err)
	}
}

func TestVerifyAndDecryptNotifyRejectsWrongPrivateKey(t *testing.T) {
	wrongPrivate, _ := generateRSAKeyPairPEM(t)
	_, merchantPublic := generateRSAKeyPairPEM(t)
	client := newNotifyTestClient(t, wrongPrivate)
	body, headers := buildNotifyRequest(t, merchantPublic, "/merchant/pay/notify", PayNotify{TradeNo: "T-NOTIFY"}, "1783000100", "notify-nonce")

	err := client.VerifyAndDecryptNotify("/merchant/pay/notify", headers, body, &PayNotify{})
	if err == nil {
		t.Fatalf("expected crypto error")
	}
	if _, ok := err.(CryptoError); !ok {
		t.Fatalf("error=%T %[1]v, want CryptoError", err)
	}
}

func TestVerifyAndDecryptNotifyRejectsTamperedBody(t *testing.T) {
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newNotifyTestClient(t, merchantPrivate)
	body, headers := buildNotifyRequest(t, merchantPublic, "/merchant/pay/notify", PayNotify{TradeNo: "T-NOTIFY"}, "1783000100", "notify-nonce")
	body[len(body)-2] ^= 0x01

	err := client.VerifyAndDecryptNotify("/merchant/pay/notify", headers, body, &PayNotify{})
	if err == nil {
		t.Fatalf("expected tampered body error")
	}
	if _, ok := err.(SignatureError); !ok {
		t.Fatalf("error=%T %[1]v, want SignatureError", err)
	}
}

func TestVerifyAndDecryptNotifyUsesRealPath(t *testing.T) {
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newNotifyTestClient(t, merchantPrivate)
	body, headers := buildNotifyRequest(t, merchantPublic, "/merchant/pay/notify", PayNotify{TradeNo: "T-NOTIFY"}, "1783000100", "notify-nonce")

	err := client.VerifyAndDecryptNotify("/api/v1/open/pay/order", headers, body, &PayNotify{})
	if err == nil {
		t.Fatalf("expected path signature mismatch")
	}
	if _, ok := err.(SignatureError); !ok {
		t.Fatalf("error=%T %[1]v, want SignatureError", err)
	}
}

func TestVerifyAndDecryptNotifyRejectsWrongMerchantReplayAndExpiredTimestamp(t *testing.T) {
	merchantPrivate, merchantPublic := generateRSAKeyPairPEM(t)
	client := newNotifyTestClient(t, merchantPrivate)
	body, headers := buildNotifyRequest(t, merchantPublic, "/merchant/pay/notify", PayNotify{TradeNo: "T-NOTIFY"}, "1783000100", "notify-nonce")

	wrongMerchant := headers.Clone()
	wrongMerchant.Set(headerMchID, "MR-WRONG")
	if err := client.VerifyAndDecryptNotify("/merchant/pay/notify", wrongMerchant, body, &PayNotify{}); err == nil {
		t.Fatal("expected wrong merchant id to be rejected")
	}

	var out PayNotify
	if err := client.VerifyAndDecryptNotify("/merchant/pay/notify", headers, body, &out); err != nil {
		t.Fatalf("first notify verification failed: %v", err)
	}
	if err := client.VerifyAndDecryptNotify("/merchant/pay/notify", headers, body, &PayNotify{}); err == nil {
		t.Fatal("expected replayed notify nonce to be rejected")
	}

	staleBody, staleHeaders := buildNotifyRequest(t, merchantPublic, "/merchant/pay/notify", PayNotify{TradeNo: "T-STALE"}, "1782999000", "stale-nonce")
	if err := client.VerifyAndDecryptNotify("/merchant/pay/notify", staleHeaders, staleBody, &PayNotify{}); err == nil {
		t.Fatal("expected stale notify timestamp to be rejected")
	}
}

func newNotifyTestClient(t *testing.T, merchantPrivateKey string) *Client {
	t.Helper()
	client, err := NewClient(Config{
		BaseURL:            "https://api.example.test",
		MchID:              "MR20260703000001",
		SecretKey:          "test-signing-key-001",
		MerchantPrivateKey: merchantPrivateKey,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	client.now = func() time.Time { return time.Unix(1783000100, 0) }
	return client
}

func buildNotifyRequest(t *testing.T, merchantPublicKey string, path string, payload any, timestamp string, nonce string) ([]byte, http.Header) {
	t.Helper()
	plain, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonical notify payload failed: %v", err)
	}
	envelope, err := EncryptEnvelope(merchantPublicKey, plain)
	if err != nil {
		t.Fatalf("encrypt notify envelope failed: %v", err)
	}
	body, err := CanonicalJSON(envelope)
	if err != nil {
		t.Fatalf("canonical notify body failed: %v", err)
	}
	signText := BuildSignText(http.MethodPost, path, "MR20260703000001", timestamp, nonce, "notify-request", body)
	headers := http.Header{}
	headers.Set(headerMchID, "MR20260703000001")
	headers.Set(headerTimestamp, timestamp)
	headers.Set(headerNonce, nonce)
	headers.Set(headerRequestID, "notify-request")
	headers.Set(headerSignature, SignHMACSHA256("test-signing-key-001", signText))

	var parsed Envelope
	if err := json.Unmarshal(body, &parsed); err != nil || parsed.EncryptedKey == "" || parsed.BizContent == "" {
		t.Fatalf("invalid notify body: %s err=%v", body, err)
	}
	if _, err := base64.StdEncoding.DecodeString(parsed.BizContent); err != nil {
		t.Fatalf("biz_content is not base64: %v", err)
	}
	return body, headers
}
