package yopay

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const protocolSignatureWindow = 5 * time.Minute

// ReplayProtector atomically records a verified protocol nonce until expiresAt.
//
// The default protector is process-local. Deployments that handle the same
// merchant notification on multiple processes should inject an implementation
// backed by their shared atomic cache.
type ReplayProtector interface {
	Claim(key string, expiresAt, now time.Time) (bool, error)
}

type memoryReplayProtector struct {
	mu     sync.Mutex
	claims map[string]time.Time
}

func newMemoryReplayProtector() *memoryReplayProtector {
	return &memoryReplayProtector{claims: make(map[string]time.Time)}
}

func (p *memoryReplayProtector) Claim(key string, expiresAt, now time.Time) (bool, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return false, fmt.Errorf("replay key is required")
	}
	if p == nil {
		return false, fmt.Errorf("replay protector is nil")
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for existingKey, existingExpiry := range p.claims {
		if !existingExpiry.After(now) {
			delete(p.claims, existingKey)
		}
	}
	if existingExpiry, ok := p.claims[key]; ok && existingExpiry.After(now) {
		return false, nil
	}
	p.claims[key] = expiresAt
	return true, nil
}

func (c *Client) validateAndClaimProtocolNonce(kind, timestamp, nonce, requestID string) error {
	parsedTimestamp, err := parseProtocolTimestamp(c.now(), timestamp)
	if err != nil {
		return SignatureError{Message: "signature timestamp is invalid or expired", RequestID: requestID}
	}
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return SignatureError{Message: "signature nonce is required", RequestID: requestID}
	}
	key := strings.Join([]string{strings.TrimSpace(kind), c.config.MchID, nonce}, ":")
	claimed, err := c.config.ReplayProtector.Claim(key, parsedTimestamp.Add(2*protocolSignatureWindow), c.now())
	if err != nil {
		return SignatureError{Message: "replay protection failed", RequestID: requestID}
	}
	if !claimed {
		return SignatureError{Message: "signature nonce replay detected", RequestID: requestID}
	}
	return nil
}

func parseProtocolTimestamp(now time.Time, raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("timestamp is required")
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value <= 0 {
		return time.Time{}, fmt.Errorf("timestamp is invalid")
	}
	parsed := time.Unix(value, 0)
	if now.Sub(parsed) > protocolSignatureWindow || parsed.Sub(now) > protocolSignatureWindow {
		return time.Time{}, fmt.Errorf("timestamp is outside the allowed window")
	}
	return parsed, nil
}
