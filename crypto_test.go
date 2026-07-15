package yopay

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"strings"
	"testing"
)

type protocolVectors struct {
	Vectors []protocolVector `json:"vectors"`
}

type protocolVector struct {
	Name             string            `json:"name"`
	Method           string            `json:"method"`
	Path             string            `json:"path"`
	MchID            string            `json:"mch_id"`
	Timestamp        string            `json:"timestamp"`
	Nonce            string            `json:"nonce"`
	RequestID        string            `json:"request_id"`
	SecretKey        string            `json:"secret_key"`
	JSONPayload      json.RawMessage   `json:"json_payload"`
	Query            map[string]string `json:"query"`
	CanonicalPayload string            `json:"canonical_payload"`
	PayloadDigest    string            `json:"payload_digest"`
	SignText         string            `json:"sign_text"`
	Signature        string            `json:"signature"`
}

func TestProtocolVector(t *testing.T) {
	vectors := loadProtocolVectors(t)
	for _, vector := range vectors.Vectors {
		t.Run(vector.Name, func(t *testing.T) {
			var canonical []byte
			var err error
			if len(vector.JSONPayload) > 0 {
				canonical, err = CanonicalJSON([]byte(vector.JSONPayload))
				if err != nil {
					t.Fatalf("canonical json failed: %v", err)
				}
			} else {
				query := url.Values{}
				for key, value := range vector.Query {
					query.Set(key, value)
				}
				canonical = []byte(CanonicalQuery(query))
			}
			if string(canonical) != vector.CanonicalPayload {
				t.Fatalf("canonical payload=%q, want %q", canonical, vector.CanonicalPayload)
			}
			if got := PayloadDigest(canonical); got != vector.PayloadDigest {
				t.Fatalf("payload digest=%s, want %s", got, vector.PayloadDigest)
			}
			signText := BuildSignText(vector.Method, vector.Path, vector.MchID, vector.Timestamp, vector.Nonce, vector.RequestID, canonical)
			if signText != vector.SignText {
				t.Fatalf("sign text=%q, want %q", signText, vector.SignText)
			}
			if got := SignHMACSHA256(vector.SecretKey, signText); got != vector.Signature {
				t.Fatalf("signature=%s, want %s", got, vector.Signature)
			}
			if !VerifyHMACSHA256(vector.SecretKey, signText, vector.Signature) {
				t.Fatalf("signature should verify")
			}
			if VerifyHMACSHA256("wrong-key", signText, vector.Signature) {
				t.Fatalf("signature should reject wrong key")
			}
		})
	}
}

func TestCanonicalJSON(t *testing.T) {
	got, err := CanonicalJSON([]byte(` { "z" : [2, {"b":true,"a":null}], "a" : {"d":4,"c":3}, "n": 10.50 } `))
	if err != nil {
		t.Fatalf("CanonicalJSON failed: %v", err)
	}
	want := `{"a":{"c":3,"d":4},"n":10.50,"z":[2,{"a":null,"b":true}]}`
	if string(got) != want {
		t.Fatalf("CanonicalJSON=%s, want %s", got, want)
	}

	got, err = CanonicalJSON(nil)
	if err != nil || string(got) != `{}` {
		t.Fatalf("CanonicalJSON(nil)=%s err=%v", got, err)
	}
	for _, value := range []string{`{"a":1}{"b":2}`, `{"a":1} trailing`} {
		if _, err := CanonicalJSON([]byte(value)); err == nil {
			t.Fatalf("CanonicalJSON must reject trailing data: %q", value)
		}
	}
	for _, value := range []string{"\u2003", "{\"a\":1}\u2003"} {
		if _, err := CanonicalJSON([]byte(value)); err == nil {
			t.Fatalf("CanonicalJSON must reject non-JSON whitespace: %q", value)
		}
	}
	got, err = CanonicalJSON([]byte(`{"😀":2,"":1}`))
	if err != nil || string(got) != `{"":1,"😀":2}` {
		t.Fatalf("CanonicalJSON non-BMP ordering=%s err=%v", got, err)
	}
}

func TestCanonicalQuery(t *testing.T) {
	values := url.Values{}
	values.Add("signature", "drop")
	values.Add("sign", "drop")
	values.Add("z", "last value")
	values.Add("a", "中 文")
	values.Add("a", "alpha")
	values.Add("empty", "")

	got := CanonicalQuery(values)
	want := "a=alpha&a=%E4%B8%AD%20%E6%96%87&empty=&z=last%20value"
	if got != want {
		t.Fatalf("CanonicalQuery=%q, want %q", got, want)
	}
}

func TestSign(t *testing.T) {
	payload := []byte(`{"a":1}`)
	signText := BuildSignText("post", " /api/v1/open/pay/order ", " MR001 ", " 1783000000 ", " nonce ", "request-001", payload)
	parts := strings.Split(signText, "\n")
	if len(parts) != 7 || parts[0] != "POST" || parts[1] != "/api/v1/open/pay/order" || parts[2] != "MR001" || parts[5] != "request-001" {
		t.Fatalf("unexpected sign text: %q", signText)
	}
	signature := SignHMACSHA256(" secret ", signText)
	if len(signature) != 64 || !VerifyHMACSHA256("secret", signText, signature) {
		t.Fatalf("unexpected signature: %s", signature)
	}
	if VerifyHMACSHA256("secret", signText, strings.Repeat("0", 64)) {
		t.Fatalf("wrong signature should be rejected")
	}
}

func TestEnvelope(t *testing.T) {
	privatePEM, publicPEM := generateRSAKeyPairPEM(t)
	plain, err := CanonicalJSON([]byte(`{"merchant_order_no":"MO-001","amount":"100.000"}`))
	if err != nil {
		t.Fatalf("canonical json failed: %v", err)
	}

	envelope, err := EncryptEnvelope(publicPEM, plain)
	if err != nil {
		t.Fatalf("EncryptEnvelope failed: %v", err)
	}
	if envelope.EncryptedKey == "" || envelope.BizContent == "" {
		t.Fatalf("unexpected empty envelope: %+v", envelope)
	}
	encryptedKey, err := base64.StdEncoding.DecodeString(envelope.EncryptedKey)
	if err != nil || len(encryptedKey) == 0 {
		t.Fatalf("invalid encrypted_key: len=%d err=%v", len(encryptedKey), err)
	}
	bizContent, err := base64.StdEncoding.DecodeString(envelope.BizContent)
	if err != nil {
		t.Fatalf("invalid biz_content: %v", err)
	}
	if len(bizContent) <= aesGCMNonceSize+16 {
		t.Fatalf("biz_content should include nonce, ciphertext, and tag, len=%d", len(bizContent))
	}

	decrypted, err := DecryptEnvelope(privatePEM, *envelope)
	if err != nil {
		t.Fatalf("DecryptEnvelope failed: %v", err)
	}
	if !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted=%s, want %s", decrypted, plain)
	}

	envelope2, err := EncryptEnvelope(publicPEM, plain)
	if err != nil {
		t.Fatalf("EncryptEnvelope second failed: %v", err)
	}
	if envelope2.EncryptedKey == envelope.EncryptedKey || envelope2.BizContent == envelope.BizContent {
		t.Fatalf("envelope encryption should be randomized")
	}
}

func TestEnvelopeRejectsWrongKeyAndTampering(t *testing.T) {
	privatePEM, publicPEM := generateRSAKeyPairPEM(t)
	wrongPrivatePEM, _ := generateRSAKeyPairPEM(t)
	envelope, err := EncryptEnvelope(publicPEM, []byte(`{"ok":true}`))
	if err != nil {
		t.Fatalf("EncryptEnvelope failed: %v", err)
	}
	if _, err := DecryptEnvelope(wrongPrivatePEM, *envelope); err == nil {
		t.Fatalf("DecryptEnvelope should reject wrong private key")
	}

	tampered := *envelope
	rawBizContent, err := base64.StdEncoding.DecodeString(tampered.BizContent)
	if err != nil {
		t.Fatalf("decode biz_content failed: %v", err)
	}
	rawBizContent[len(rawBizContent)-1] ^= 0x01
	tampered.BizContent = base64.StdEncoding.EncodeToString(rawBizContent)
	if _, err := DecryptEnvelope(privatePEM, tampered); err == nil {
		t.Fatalf("DecryptEnvelope should reject tampered biz_content")
	}

	tampered = *envelope
	rawEncryptedKey, err := base64.StdEncoding.DecodeString(tampered.EncryptedKey)
	if err != nil {
		t.Fatalf("decode encrypted_key failed: %v", err)
	}
	rawEncryptedKey[len(rawEncryptedKey)-1] ^= 0x01
	tampered.EncryptedKey = base64.StdEncoding.EncodeToString(rawEncryptedKey)
	if _, err := DecryptEnvelope(privatePEM, tampered); err == nil {
		t.Fatalf("DecryptEnvelope should reject tampered encrypted_key")
	}
}

func TestEnvelopeAcceptsProtocolMinimumEmptyPlaintext(t *testing.T) {
	privatePEM, publicPEM := generateRSAKeyPairPEM(t)
	envelope, err := EncryptEnvelope(publicPEM, nil)
	if err != nil {
		t.Fatalf("EncryptEnvelope failed: %v", err)
	}
	plain, err := DecryptEnvelope(privatePEM, *envelope)
	if err != nil {
		t.Fatalf("DecryptEnvelope failed: %v", err)
	}
	if len(plain) != 0 {
		t.Fatalf("empty plaintext=%q", plain)
	}
}

func TestRSAKeyParsing(t *testing.T) {
	privatePEM, publicPEM := generateRSAKeyPairPEM(t)
	if _, err := ParseRSAPrivateKey(privatePEM); err != nil {
		t.Fatalf("ParseRSAPrivateKey failed: %v", err)
	}
	if _, err := ParseRSAPublicKey(publicPEM); err != nil {
		t.Fatalf("ParseRSAPublicKey failed: %v", err)
	}
	oneLinePrivate := strings.ReplaceAll(strings.TrimSpace(privatePEM), "\n", "\\n")
	oneLinePublic := strings.ReplaceAll(strings.TrimSpace(publicPEM), "\n", "\\n")
	if _, err := ParseRSAPrivateKey(oneLinePrivate); err != nil {
		t.Fatalf("ParseRSAPrivateKey escaped failed: %v", err)
	}
	if _, err := ParseRSAPublicKey(oneLinePublic); err != nil {
		t.Fatalf("ParseRSAPublicKey escaped failed: %v", err)
	}
}

func loadProtocolVectors(t *testing.T) protocolVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/protocol_vectors.json")
	if err != nil {
		t.Fatalf("read protocol vectors failed: %v", err)
	}
	var vectors protocolVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("parse protocol vectors failed: %v", err)
	}
	return vectors
}

func generateRSAKeyPairPEM(t *testing.T) (string, string) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key failed: %v", err)
	}
	privateBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal private key failed: %v", err)
	}
	publicBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key failed: %v", err)
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateBytes})
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicBytes})
	return string(privatePEM), string(publicPEM)
}
