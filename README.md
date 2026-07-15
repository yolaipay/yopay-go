# YoPay Go SDK

YoPay Go SDK 是 Pay Open API 的商户侧 Go SDK。SDK 负责为 Open API 请求签名，加密 Open POST 请求，验签并解密 Open POST 响应，以及处理 YoPay 平台投递到商户 `notify_url` 的加密通知。

仓库地址：`https://git.yolaila.top/SDK/yopay-go.git`

安装：

```bash
go get git.yolaila.top/SDK/yopay-go
```

导入：

```go
import yopay "git.yolaila.top/SDK/yopay-go"
```

## 配置

```go
client, err := yopay.NewClient(yopay.Config{
    BaseURL:            "https://pay.example.com",
    OpenAPIPrefix:      "/api/v1/open", // 可选；默认就是该值
    MchID:              os.Getenv("YOPAY_MCH_ID"),
    SecretKey:          os.Getenv("YOPAY_SECRET_KEY"),
    PlatformPublicKey:  os.Getenv("YOPAY_PLATFORM_PUBLIC_KEY"),
    MerchantPrivateKey: os.Getenv("YOPAY_MERCHANT_PRIVATE_KEY"),
})
```

环境变量统一使用 `YOPAY_` 前缀：

- `YOPAY_BASE_URL`
- `YOPAY_MCH_ID`
- `YOPAY_SECRET_KEY`
- `YOPAY_PLATFORM_PUBLIC_KEY`
- `YOPAY_MERCHANT_PRIVATE_KEY`
- `YOPAY_NOTIFY_URL`

`BaseURL` 只填写协议、域名和可选端口，不包含 `/api/v1/open`。Open API 请求路径由 `OpenAPIPrefix + relative path` 拼接生成，`OpenAPIPrefix` 默认值为 `/api/v1/open`。

SDK 会发送 `X-Mch-Id`、`X-Timestamp`、`X-Nonce`、`X-Signature`、`X-Request-Id`。SDK 不发送 `X-Access-Key` 或 `X-Secret-Key`。

这些字段使用固定七行签名：`METHOD`、`PATH`、`MCH_ID`、`TIMESTAMP`、`NONCE`、`REQUEST_ID`、`PAYLOAD_DIGEST`。POST 成功响应和商户通知都会校验商户号、请求 ID、±5 分钟时间窗、nonce 防重放和签名；POST 响应的 `X-Request-Id` 必须回显本次请求的值。

SDK 默认使用进程内 replay cache。多实例部署时，应在 `Config.ReplayProtector` 注入基于 Redis 等共享存储的原子实现；这只负责协议 nonce 防重放，业务仍必须按 `trade_no + notify_type` 幂等。

## 自定义 HTTPDoer

SDK 使用标准的 `HTTPDoer` 接口，商户可以接入自己的 HTTP client、代理、TLS 配置、连接池、链路追踪、熔断、限流或测试 mock。

```go
type tracedHTTPClient struct {
    base *http.Client
}

func (c tracedHTTPClient) Do(req *http.Request) (*http.Response, error) {
    req.Header.Set("X-Merchant-Trace", "trace-id")
    return c.base.Do(req)
}

client, err := yopay.NewClient(yopay.Config{
    BaseURL:            os.Getenv("YOPAY_BASE_URL"),
    MchID:              os.Getenv("YOPAY_MCH_ID"),
    SecretKey:          os.Getenv("YOPAY_SECRET_KEY"),
    PlatformPublicKey:  os.Getenv("YOPAY_PLATFORM_PUBLIC_KEY"),
    MerchantPrivateKey: os.Getenv("YOPAY_MERCHANT_PRIVATE_KEY"),
    HTTPClient:         tracedHTTPClient{base: http.DefaultClient},
})
```

## 自定义 Logger

`Logger` 是可选配置。`Logger` 为空时 SDK 不输出日志。`Debug` 只控制 SDK 内部最小技术日志；SDK 不实现、不承诺、不接管商户 Logger 的字段输出、采样、脱敏、落盘或审计策略。

SDK 默认日志不会主动输出请求或响应业务体、`secret_key`、商户私钥、平台公钥完整内容、`encrypted_key`、`biz_content`、付款账号、收款账号、证件号、手机号或邮箱。

```go
type merchantLogger struct{}

func (merchantLogger) Debugf(ctx context.Context, format string, args ...any) {}
func (merchantLogger) Infof(ctx context.Context, format string, args ...any)  {}
func (merchantLogger) Warnf(ctx context.Context, format string, args ...any)  {}
func (merchantLogger) Errorf(ctx context.Context, format string, args ...any) {}

client, err := yopay.NewClient(yopay.Config{
    BaseURL:            os.Getenv("YOPAY_BASE_URL"),
    MchID:              os.Getenv("YOPAY_MCH_ID"),
    SecretKey:          os.Getenv("YOPAY_SECRET_KEY"),
    PlatformPublicKey:  os.Getenv("YOPAY_PLATFORM_PUBLIC_KEY"),
    MerchantPrivateKey: os.Getenv("YOPAY_MERCHANT_PRIVATE_KEY"),
    Logger:             merchantLogger{},
    Debug:              true,
})
```

## 创建收款订单

`Order` 对应 Open API 相对路径 `/pay/order`。POST 请求会先加密业务 JSON，再对最终信封 body 签名。

```go
resp, err := client.Order(context.Background(), yopay.OrderRequest{
    MerchantOrderNo: "MO-202607030001",
    Amount:          "20.000",
    CurrencyCode:    "USD",
    Scene:           "qr",
    Subject:         "PayOpenOrder",
    NotifyURL:       os.Getenv("YOPAY_NOTIFY_URL"),
    ClientIP:        "127.0.0.1",
    Payer: yopay.Payer{
        MerchantUserID: "payer-10001",
        AccountType:    3,
        AccountNo:      "openid-10001",
    },
})
if err != nil {
    return err
}
fmt.Println(resp.TradeNo, resp.StatusLabel)
```

金额字段使用字符串，避免浮点数精度问题。下单请求不接收也不暴露 `provider_id`，平台按后端路由规则选择 provider。

## 退款、提现、关单和查询

常用方法：

- `Refund(ctx, yopay.RefundRequest)`：创建退款订单，对应 `/pay/refund`。
- `Withdraw(ctx, yopay.WithdrawRequest)`：创建提现 / 代付订单，对应 `/pay/payout`。
- `CloseOrder(ctx, yopay.CloseOrderRequest)`：关闭未成功订单，对应 `/pay/close`。
- `QueryOrder(ctx, yopay.QueryOrderRequest)`：查询收款 / 退款订单，对应 `/pay/query`。
- `QueryWithdraw(ctx, yopay.QueryWithdrawRequest)`：查询提现 / 代付订单，对应 `/pay/withdrawQuery`。
- `Bills(ctx, yopay.BillsRequest)`：查询账务流水，对应 `/bill/list`。

GET 请求只签名、不加密。POST 请求均使用加密信封。

查询收款或退款订单：

```go
resp, err := client.QueryOrder(context.Background(), yopay.QueryOrderRequest{
    TradeNo:   "260703070001100100000001",
    TradeType: 1,
})
if err != nil {
    return err
}
fmt.Println(resp.TradeNo, resp.StatusLabel)
```

创建提现 / 代付订单：

```go
resp, err := client.Withdraw(context.Background(), yopay.WithdrawRequest{
    MerchantOrderNo: "WD-202607030001",
    Amount:          "30.000",
    CurrencyCode:    "USD",
    NotifyURL:       os.Getenv("YOPAY_NOTIFY_URL"),
    SubjectType:     2,
    Payee: yopay.WithdrawPayee{
        AccountType:    1,
        AccountName:    "Alice",
        AccountNo:      "6222000000000000000",
        MerchantUserID: "payee-10001",
    },
})
```

查询账务流水：

```go
bills, err := client.Bills(context.Background(), yopay.BillsRequest{
    SourceBizNo:  "260703070001100100000001",
    Page:         1,
    PageSize:     20,
    CurrencyCode: "USD",
})
```

## 商户通知验签解密

`VerifyAndDecryptNotify` 用于商户收到 YoPay 平台投递到 `notify_url` 的通知后验签和解密，不用于 provider 上游回调。

```go
func notifyHandler(client *yopay.Client) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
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
	}
}
```

`path` 参数必须传商户服务实际收到的通知路径，例如 `/pay/notify`，不能传 YoPay Open API 路径。通知 body 必须使用 HTTP 原始 body 字节参与验签，不要先格式化 JSON。

验签、解密和商户本地幂等处理成功后，回执必须是 HTTP `200 OK` 且 body 为 JSON 对象数值 `{"code":0}`。HTTP `204`、其他 2xx、空 body、非 JSON、JSON 非对象、缺少 `code`、`null`、字符串 `"0"` 或非零 `code` 都会被 YoPay 判定为未确认并重推。

平台最多自动投递 10 次，首次投递也计入；每次投递最长等待 60 秒。重试间隔依次为 1 分钟、2 分钟、10 分钟、30 分钟、1 小时、2 小时、4 小时、6 小时、10 小时。连续未收到成功回执后，平台会停止自动重试并将通知记录标记为失败，商户可在商户后台发起重发。每次投递会使用新的签名头，密文 body 可以保持不变；SDK 不替商户处理重复通知，业务仍应以 `trade_no + notify_type` 幂等。

## 示例

```bash
go run ./examples/payin --help
go run ./examples/payin --dry-run
go run ./examples/notify_server --help
go run ./examples/notify_server --dry-run
```

`examples/payin` 展示自定义 `HTTPDoer`、自定义 `Logger` 和 `Order` 调用。`examples/notify_server` 展示商户通知服务的验签解密处理。

## 真实后端集成测试

真实后端集成测试默认跳过。仅在已经准备好 YoPay 后端和 Open API 凭证时运行：

```bash
YOPAY_SDK_INTEGRATION=1 \
YOPAY_BASE_URL=http://127.0.0.1:8888 \
YOPAY_MCH_ID=... \
YOPAY_SECRET_KEY=... \
YOPAY_PLATFORM_PUBLIC_KEY='...' \
YOPAY_MERCHANT_PRIVATE_KEY='...' \
YOPAY_NOTIFY_URL=http://127.0.0.1:8899/pay/notify \
go test ./... -run TestIntegration -count=1
```

可选测试变量：

- `YOPAY_TEST_TRADE_NO`
- `YOPAY_TEST_MERCHANT_ORDER_NO`
- `YOPAY_TEST_TRADE_TYPE`
- `YOPAY_TEST_CLOSE_TRADE_NO`
- `YOPAY_TEST_CLOSE_MERCHANT_ORDER_NO`
- `YOPAY_TEST_CLOSE_TRADE_TYPE`

## 常见错误

- `ConfigError`：SDK 必填配置缺失或格式不正确。
- `APIError`：YoPay 返回了标准业务错误，例如订单不存在或参数无效。
- `HTTPError`：HTTP 状态码不是 2xx，或响应体超过 SDK 限制。
- `SignatureError`：响应或通知验签失败。
- `CryptoError`：RSA/AES 解密失败、私钥不匹配，或加密信封格式错误。
