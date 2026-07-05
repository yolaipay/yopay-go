package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	yopay "git.yolaila.top/SDK/yopay-go"
)

func main() {
	dryRun := flag.Bool("dry-run", false, "print the request payload without sending it")
	flag.Parse()

	req := yopay.OrderRequest{
		MerchantOrderNo: fmt.Sprintf("MO-%d", time.Now().Unix()),
		Amount:          getenv("YOPAY_AMOUNT", "20.000"),
		CurrencyCode:    getenv("YOPAY_CURRENCY", "USD"),
		Scene:           getenv("YOPAY_SCENE", "qr"),
		NotifyURL:       os.Getenv("YOPAY_NOTIFY_URL"),
		Subject:         "YoPay SDK order",
		Payer: yopay.Payer{
			MerchantUserID: getenv("YOPAY_PAYER_USER_ID", "payer-10001"),
			AccountType:    3,
			AccountNo:      getenv("YOPAY_PAYER_ACCOUNT_NO", "openid-10001"),
		},
	}

	if *dryRun {
		fmt.Printf("dry-run order request: %+v\n", req)
		return
	}

	client, err := yopay.NewClient(yopay.Config{
		BaseURL:            getenv("YOPAY_BASE_URL", "http://127.0.0.1:8888"),
		MchID:              os.Getenv("YOPAY_MCH_ID"),
		SecretKey:          os.Getenv("YOPAY_SECRET_KEY"),
		PlatformPublicKey:  os.Getenv("YOPAY_PLATFORM_PUBLIC_KEY"),
		MerchantPrivateKey: os.Getenv("YOPAY_MERCHANT_PRIVATE_KEY"),
		HTTPClient:         tracedHTTPClient{base: http.DefaultClient},
		Logger:             stdoutLogger{},
		Debug:              os.Getenv("YOPAY_DEBUG") == "1",
	})
	if err != nil {
		fatal(err)
	}
	resp, err := client.Order(context.Background(), req)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("order response: %+v\n", resp)
}

type tracedHTTPClient struct {
	base *http.Client
}

func (c tracedHTTPClient) Do(req *http.Request) (*http.Response, error) {
	req.Header.Set("X-Merchant-Trace", fmt.Sprintf("trace-%d", time.Now().UnixNano()))
	return c.base.Do(req)
}

type stdoutLogger struct{}

func (stdoutLogger) Debugf(_ context.Context, format string, args ...any) {
	fmt.Printf("debug: "+format+"\n", args...)
}
func (stdoutLogger) Infof(_ context.Context, format string, args ...any) {
	fmt.Printf("info: "+format+"\n", args...)
}
func (stdoutLogger) Warnf(_ context.Context, format string, args ...any) {
	fmt.Printf("warn: "+format+"\n", args...)
}
func (stdoutLogger) Errorf(_ context.Context, format string, args ...any) {
	fmt.Printf("error: "+format+"\n", args...)
}

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
