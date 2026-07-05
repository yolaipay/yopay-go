package yopay

import (
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultOpenAPIPrefix is the default path prefix for YoPay Open API.
	DefaultOpenAPIPrefix = "/api/v1/open"

	defaultHTTPTimeout = 30 * time.Second
)

// Config contains the merchant-side SDK configuration.
type Config struct {
	BaseURL            string
	OpenAPIPrefix      string
	MchID              string
	SecretKey          string
	PlatformPublicKey  string
	MerchantPrivateKey string

	HTTPClient HTTPDoer
	Logger     Logger
	Debug      bool
}

func (c Config) withDefaults() Config {
	c.BaseURL = strings.TrimSpace(c.BaseURL)
	c.OpenAPIPrefix = strings.TrimSpace(c.OpenAPIPrefix)
	if c.OpenAPIPrefix == "" {
		c.OpenAPIPrefix = DefaultOpenAPIPrefix
	}
	c.OpenAPIPrefix = normalizePathPrefix(c.OpenAPIPrefix)
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	if c.Logger == nil {
		c.Logger = noopLogger{}
	}
	return c
}

func normalizePathPrefix(prefix string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" || prefix == "/" {
		return ""
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	return strings.TrimRight(prefix, "/")
}
