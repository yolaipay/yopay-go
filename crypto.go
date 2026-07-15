package yopay

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
)

const aesGCMNonceSize = 12

// Envelope is the encrypted Open API payload wrapper used for POST requests,
// POST responses, and merchant notifications.
type Envelope struct {
	EncryptedKey string `json:"encrypted_key"`
	BizContent   string `json:"biz_content"`
}

// CanonicalJSON returns JSON with object keys sorted by ASCII order and no
// insignificant whitespace.
func CanonicalJSON(value any) ([]byte, error) {
	switch typed := value.(type) {
	case nil:
		return []byte("{}"), nil
	case []byte:
		return canonicalizeJSONBytes(typed)
	case string:
		return canonicalizeJSONBytes([]byte(typed))
	default:
		data, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		return canonicalizeJSONBytes(data)
	}
}

func canonicalizeJSONBytes(data []byte) ([]byte, error) {
	data = trimJSONWhitespace(data)
	if len(data) == 0 {
		return []byte("{}"), nil
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("invalid trailing JSON data")
		}
		return nil, err
	}
	return marshalCanonicalJSON(value)
}

// trimJSONWhitespace intentionally accepts only the four whitespace bytes
// defined by JSON (SP, TAB, CR, LF), not every Unicode space recognized by
// strings or bytes helpers.
func trimJSONWhitespace(data []byte) []byte {
	start := 0
	for start < len(data) && isJSONWhitespace(data[start]) {
		start++
	}
	end := len(data)
	for end > start && isJSONWhitespace(data[end-1]) {
		end--
	}
	return data[start:end]
}

func isJSONWhitespace(value byte) bool {
	return value == ' ' || value == '\t' || value == '\r' || value == '\n'
}

func marshalCanonicalJSON(value any) ([]byte, error) {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)

		var buf bytes.Buffer
		buf.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			keyData, _ := json.Marshal(key)
			buf.Write(keyData)
			buf.WriteByte(':')
			valueData, err := marshalCanonicalJSON(typed[key])
			if err != nil {
				return nil, err
			}
			buf.Write(valueData)
		}
		buf.WriteByte('}')
		return buf.Bytes(), nil
	case []any:
		var buf bytes.Buffer
		buf.WriteByte('[')
		for i, item := range typed {
			if i > 0 {
				buf.WriteByte(',')
			}
			itemData, err := marshalCanonicalJSON(item)
			if err != nil {
				return nil, err
			}
			buf.Write(itemData)
		}
		buf.WriteByte(']')
		return buf.Bytes(), nil
	default:
		return json.Marshal(typed)
	}
}

// CanonicalQuery returns the Open GET canonical payload string.
func CanonicalQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		normalizedKey := strings.TrimSpace(key)
		if normalizedKey == "" || isSignatureQueryKey(normalizedKey) {
			continue
		}
		keys = append(keys, normalizedKey)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		items := append([]string(nil), values[key]...)
		sort.Strings(items)
		for _, value := range items {
			parts = append(parts, percentEncode(key)+"="+percentEncode(value))
		}
	}
	return strings.Join(parts, "&")
}

func isSignatureQueryKey(key string) bool {
	key = strings.ToLower(strings.TrimSpace(key))
	return key == "signature" || key == "sign"
}

func percentEncode(value string) string {
	escaped := url.QueryEscape(value)
	return strings.ReplaceAll(escaped, "+", "%20")
}

// PayloadDigest returns hex(sha256(canonicalPayload)).
func PayloadDigest(canonicalPayload []byte) string {
	digest := sha256.Sum256(canonicalPayload)
	return hex.EncodeToString(digest[:])
}

// BuildSignText returns the fixed 7-line sign text used for Open API requests,
// successful responses, and merchant notifications. Signing X-Request-Id
// binds a response to the request that initiated it.
func BuildSignText(method, path, mchID, timestamp, nonce, requestID string, canonicalPayload []byte) string {
	return strings.Join([]string{
		strings.ToUpper(strings.TrimSpace(method)),
		strings.TrimSpace(path),
		strings.TrimSpace(mchID),
		strings.TrimSpace(timestamp),
		strings.TrimSpace(nonce),
		strings.TrimSpace(requestID),
		PayloadDigest(canonicalPayload),
	}, "\n")
}

// SignHMACSHA256 signs the sign text with HMAC-SHA256 and returns lowercase hex.
func SignHMACSHA256(secretKey, signText string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secretKey)))
	_, _ = mac.Write([]byte(signText))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMACSHA256 verifies an HMAC-SHA256 signature in constant time.
func VerifyHMACSHA256(secretKey, signText, signature string) bool {
	expected := SignHMACSHA256(secretKey, signText)
	provided := strings.ToLower(strings.TrimSpace(signature))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}

// EncryptEnvelope encrypts canonical business JSON for a receiver public key.
func EncryptEnvelope(receiverPublicKeyPEM string, plainJSON []byte) (*Envelope, error) {
	publicKey, err := ParseRSAPublicKey(receiverPublicKeyPEM)
	if err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	contentKey := make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, contentKey); err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	encryptedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, publicKey, contentKey, nil)
	if err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	bizContent, err := encryptAESGCM(contentKey, plainJSON)
	if err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	return &Envelope{
		EncryptedKey: base64.StdEncoding.EncodeToString(encryptedKey),
		BizContent:   base64.StdEncoding.EncodeToString(bizContent),
	}, nil
}

// DecryptEnvelope decrypts an Open API encrypted envelope with the receiver private key.
func DecryptEnvelope(receiverPrivateKeyPEM string, envelope Envelope) ([]byte, error) {
	privateKey, err := ParseRSAPrivateKey(receiverPrivateKeyPEM)
	if err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	encryptedKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(envelope.EncryptedKey))
	if err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	contentKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, privateKey, encryptedKey, nil)
	if err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	bizContent, err := base64.StdEncoding.DecodeString(strings.TrimSpace(envelope.BizContent))
	if err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	plain, err := decryptAESGCM(contentKey, bizContent)
	if err != nil {
		return nil, CryptoError{Message: err.Error()}
	}
	return plain, nil
}

func encryptAESGCM(contentKey []byte, plain []byte) ([]byte, error) {
	if len(contentKey) != 32 {
		return nil, fmt.Errorf("content key must be 32 bytes")
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, aesGCMNonceSize)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aesGCMNonceSize)
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plain, nil)
	return append(nonce, sealed...), nil
}

func decryptAESGCM(contentKey []byte, payload []byte) ([]byte, error) {
	if len(contentKey) != 32 {
		return nil, fmt.Errorf("content key must be 32 bytes")
	}
	if len(payload) < aesGCMNonceSize+16 {
		return nil, fmt.Errorf("biz_content too short")
	}
	block, err := aes.NewCipher(contentKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, aesGCMNonceSize)
	if err != nil {
		return nil, err
	}
	nonce := payload[:aesGCMNonceSize]
	ciphertext := payload[aesGCMNonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// ParseRSAPublicKey parses PKIX or PKCS#1 RSA public key PEM.
func ParseRSAPublicKey(raw string) (*rsa.PublicKey, error) {
	raw = normalizePublicKeyPEM(raw)
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, fmt.Errorf("invalid rsa public key pem")
	}
	if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("public key is not rsa")
		}
		return rsaKey, nil
	}
	if key, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("parse rsa public key failed")
}

// ParseRSAPrivateKey parses PKCS#8 or PKCS#1 RSA private key PEM.
func ParseRSAPrivateKey(raw string) (*rsa.PrivateKey, error) {
	raw = normalizePrivateKeyPEM(raw)
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, fmt.Errorf("invalid rsa private key pem")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("private key is not rsa")
		}
		return rsaKey, nil
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, fmt.Errorf("parse rsa private key failed")
}

func normalizePrivateKeyPEM(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	raw = strings.ReplaceAll(raw, "\\r\\n", "\n")
	raw = strings.ReplaceAll(raw, "\\n", "\n")
	if strings.Contains(raw, "BEGIN PRIVATE KEY") || strings.Contains(raw, "BEGIN RSA PRIVATE KEY") {
		return raw
	}
	raw = stripPEMWhitespace(raw)
	return wrapPEM("PRIVATE KEY", raw)
}

func normalizePublicKeyPEM(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	raw = strings.ReplaceAll(raw, "\\r\\n", "\n")
	raw = strings.ReplaceAll(raw, "\\n", "\n")
	if strings.Contains(raw, "BEGIN PUBLIC KEY") || strings.Contains(raw, "BEGIN RSA PUBLIC KEY") {
		return raw
	}
	raw = stripPEMWhitespace(raw)
	return wrapPEM("PUBLIC KEY", raw)
}

func stripPEMWhitespace(raw string) string {
	raw = strings.ReplaceAll(raw, "\n", "")
	raw = strings.ReplaceAll(raw, "\r", "")
	raw = strings.ReplaceAll(raw, " ", "")
	raw = strings.ReplaceAll(raw, "\t", "")
	return raw
}

func wrapPEM(kind string, body string) string {
	var builder strings.Builder
	builder.WriteString("-----BEGIN ")
	builder.WriteString(kind)
	builder.WriteString("-----\n")
	for len(body) > 64 {
		builder.WriteString(body[:64])
		builder.WriteByte('\n')
		body = body[64:]
	}
	if body != "" {
		builder.WriteString(body)
		builder.WriteByte('\n')
	}
	builder.WriteString("-----END ")
	builder.WriteString(kind)
	builder.WriteString("-----")
	return builder.String()
}
