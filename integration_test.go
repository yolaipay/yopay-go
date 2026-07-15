package yopay

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestIntegration(t *testing.T) {
	if os.Getenv("YOPAY_SDK_INTEGRATION") != "1" {
		t.Skip("set YOPAY_SDK_INTEGRATION=1 to run real YoPay SDK integration tests")
	}
	baseURL := requiredEnv(t, "YOPAY_BASE_URL")
	mchID := requiredEnv(t, "YOPAY_MCH_ID")
	secretKey := requiredEnv(t, "YOPAY_SECRET_KEY")
	platformPublicKey := requiredEnv(t, "YOPAY_PLATFORM_PUBLIC_KEY")
	merchantPrivateKey := requiredEnv(t, "YOPAY_MERCHANT_PRIVATE_KEY")
	notifyURL := requiredEnv(t, "YOPAY_NOTIFY_URL")

	checkingHTTP := &headerCheckingDoer{base: http.DefaultClient, t: t}
	client, err := NewClient(Config{
		BaseURL:            baseURL,
		MchID:              mchID,
		SecretKey:          secretKey,
		PlatformPublicKey:  platformPublicKey,
		MerchantPrivateKey: merchantPrivateKey,
		HTTPClient:         checkingHTTP,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	verifyNotifyMockServer(t, client, merchantPrivateKey, secretKey)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	merchantOrderNo := fmt.Sprintf("SDK-INTEG-%d", time.Now().UnixNano())
	payin, err := client.Order(ctx, OrderRequest{
		MerchantOrderNo: merchantOrderNo,
		Amount:          getenvDefault("YOPAY_TEST_AMOUNT", "1.000"),
		CurrencyCode:    getenvDefault("YOPAY_TEST_CURRENCY", "USD"),
		Scene:           getenvDefault("YOPAY_TEST_SCENE", "qr"),
		NotifyURL:       notifyURL,
		Subject:         "YoPay SDK integration payin",
		ClientIP:        getenvDefault("YOPAY_TEST_CLIENT_IP", "127.0.0.1"),
		Payer: Payer{
			MerchantUserID: getenvDefault("YOPAY_TEST_PAYER_USER_ID", "sdk-integration-payer"),
			AccountType:    envInt("YOPAY_TEST_PAYER_ACCOUNT_TYPE", 3),
			AccountNo:      getenvDefault("YOPAY_TEST_PAYER_ACCOUNT_NO", "sdk-integration-openid"),
		},
	})
	if err != nil {
		t.Fatalf("encrypted Order failed: %v", err)
	}
	if payin == nil || payin.TradeNo == "" || payin.MerchantOrderNo != merchantOrderNo {
		t.Fatalf("unexpected payin response: %+v", payin)
	}

	queried, err := client.QueryOrder(ctx, QueryOrderRequest{TradeNo: payin.TradeNo, TradeType: 1})
	if err != nil {
		t.Fatalf("signed QueryOrder failed: %v", err)
	}
	if queried == nil || queried.TradeNo != payin.TradeNo {
		t.Fatalf("unexpected query response: %+v", queried)
	}

	if _, err := client.CloseOrder(ctx, CloseOrderRequest{TradeNo: payin.TradeNo, TradeType: 1}); err != nil {
		t.Logf("encrypted CloseOrder returned business/runtime result: %v", err)
	}

	if checkingHTTP.legacyHeaderSeen {
		t.Fatalf("SDK sent legacy X-Access-Key or X-Secret-Key headers")
	}
	if !checkingHTTP.sawGET {
		t.Fatalf("integration did not execute signed GET")
	}
	if !checkingHTTP.sawPOST {
		t.Fatalf("integration did not execute encrypted POST")
	}
	if checkingHTTP.plainPOSTSeen {
		t.Fatalf("SDK sent a plaintext POST body")
	}
}

type headerCheckingDoer struct {
	base             *http.Client
	t                *testing.T
	sawGET           bool
	sawPOST          bool
	legacyHeaderSeen bool
	plainPOSTSeen    bool
}

func (d *headerCheckingDoer) Do(req *http.Request) (*http.Response, error) {
	if req.Header.Get("X-Access-Key") != "" || req.Header.Get("X-Secret-Key") != "" {
		d.legacyHeaderSeen = true
	}
	if req.Method == http.MethodGet {
		d.sawGET = true
	}
	if req.Method == http.MethodPost {
		d.sawPOST = true
		if req.Body != nil {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				d.t.Fatalf("read SDK request body failed: %v", err)
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
			req.ContentLength = int64(len(body))
			var envelope map[string]any
			if err := json.Unmarshal(body, &envelope); err != nil || len(envelope) != 2 || envelope["encrypted_key"] == nil || envelope["biz_content"] == nil {
				d.plainPOSTSeen = true
			}
			bodyText := string(body)
			if strings.Contains(bodyText, "merchant_order_no") || strings.Contains(bodyText, "account_no") || strings.Contains(bodyText, "payer") || strings.Contains(bodyText, "payee") {
				d.plainPOSTSeen = true
			}
		}
	}
	return d.base.Do(req)
}

func verifyNotifyMockServer(t *testing.T, client *Client, merchantPrivateKey string, secretKey string) {
	t.Helper()
	merchantPublicKey := publicKeyPEMFromPrivateKey(t, merchantPrivateKey)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}
		var notify PayNotify
		if err := client.VerifyAndDecryptNotify(r.URL.Path, r.Header, body, &notify); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if notify.TradeNo != "SDK-NOTIFY" || notify.NotifyType != "payin.success" {
			http.Error(w, "unexpected notify payload", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer server.Close()

	path := "/sdk/mock/notify"
	body := buildNotifyBody(t, merchantPublicKey, PayNotify{NotifyType: "payin.success", TradeNo: "SDK-NOTIFY", Status: 2})
	timestamp := strconv.FormatInt(client.now().Unix(), 10)
	nonce := "integration-notify-nonce"
	signText := BuildSignText(http.MethodPost, path, client.config.MchID, timestamp, nonce, "integration-notify", body)
	req, err := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build notify request failed: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(headerMchID, client.config.MchID)
	req.Header.Set(headerTimestamp, timestamp)
	req.Header.Set(headerNonce, nonce)
	req.Header.Set(headerRequestID, "integration-notify")
	req.Header.Set(headerSignature, SignHMACSHA256(secretKey, signText))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post mock notify failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("mock notify status=%d body=%s", resp.StatusCode, respBody)
	}
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read mock notify response failed: %v", err)
	}
	if string(respBody) != `{"code":0}` {
		t.Fatalf("mock notify acknowledgement body=%s", respBody)
	}
}

func buildNotifyBody(t *testing.T, merchantPublicKey string, payload any) []byte {
	t.Helper()
	plain, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonical notify payload failed: %v", err)
	}
	envelope, err := EncryptEnvelope(merchantPublicKey, plain)
	if err != nil {
		t.Fatalf("encrypt notify failed: %v", err)
	}
	body, err := CanonicalJSON(envelope)
	if err != nil {
		t.Fatalf("canonical notify body failed: %v", err)
	}
	return body
}

func publicKeyPEMFromPrivateKey(t *testing.T, privateKeyPEM string) string {
	t.Helper()
	privateKey, err := ParseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		t.Fatalf("parse merchant private key failed: %v", err)
	}
	publicBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal merchant public key failed: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicBytes}))
}

func requiredEnv(t *testing.T, key string) string {
	t.Helper()
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		t.Fatalf("%s is required when YOPAY_SDK_INTEGRATION=1", key)
	}
	return value
}

func getenvDefault(key string, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func envInt(key string, fallback int) int {
	switch strings.TrimSpace(os.Getenv(key)) {
	case "1":
		return 1
	case "2":
		return 2
	case "3":
		return 3
	case "4":
		return 4
	default:
		return fallback
	}
}
