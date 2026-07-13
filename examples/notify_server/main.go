package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"

	yopay "git.yolaila.top/SDK/yopay-go"
)

func main() {
	addr := flag.String("addr", ":8899", "listen address")
	path := flag.String("path", "/pay/notify", "notify path")
	dryRun := flag.Bool("dry-run", false, "print server configuration without listening")
	flag.Parse()
	if *dryRun {
		fmt.Printf("dry-run notify server addr=%s path=%s\n", *addr, *path)
		return
	}

	client, err := yopay.NewClient(yopay.Config{
		BaseURL:            getenv("YOPAY_BASE_URL", "http://127.0.0.1:8888"),
		MchID:              os.Getenv("YOPAY_MCH_ID"),
		SecretKey:          os.Getenv("YOPAY_SECRET_KEY"),
		MerchantPrivateKey: os.Getenv("YOPAY_MERCHANT_PRIVATE_KEY"),
		Logger:             stdoutLogger{},
		Debug:              os.Getenv("YOPAY_DEBUG") == "1",
	})
	if err != nil {
		fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(*path, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body failed", http.StatusBadRequest)
			return
		}
		var notify yopay.PayNotify
		if err := client.VerifyAndDecryptNotify(r.URL.Path, r.Header, body, &notify); err != nil {
			http.Error(w, "invalid notify", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	})

	fmt.Printf("listening on %s path=%s\n", *addr, *path)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		fatal(err)
	}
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
