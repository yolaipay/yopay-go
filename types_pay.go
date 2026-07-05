package yopay

// OrderRequest creates a pay-in order.
type OrderRequest struct {
	MerchantOrderNo string `json:"merchant_order_no"`
	Amount          string `json:"amount"`
	CurrencyCode    string `json:"currency_code"`
	Scene           string `json:"scene"`
	Subject         string `json:"subject,omitempty"`
	Description     string `json:"description,omitempty"`
	NotifyURL       string `json:"notify_url,omitempty"`
	ReturnURL       string `json:"return_url,omitempty"`
	ExpiredAt       string `json:"expired_at,omitempty"`
	ClientIP        string `json:"client_ip,omitempty"`
	Payer           Payer  `json:"payer"`
	Extra           string `json:"extra,omitempty"`
}

// Payer is the merchant-side payer object for pay-in orders.
type Payer struct {
	MerchantUserID string `json:"merchant_user_id"`
	AccountType    int    `json:"account_type"`
	AccountNo      string `json:"account_no"`
	AccountName    string `json:"account_name,omitempty"`
	IdentityNo     string `json:"identity_no,omitempty"`
	Mobile         string `json:"mobile,omitempty"`
	Email          string `json:"email,omitempty"`
}

// RefundRequest creates a refund order.
type RefundRequest struct {
	OriginTradeNo   string `json:"origin_trade_no"`
	MerchantOrderNo string `json:"merchant_order_no"`
	Amount          string `json:"amount"`
	NotifyURL       string `json:"notify_url,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// CloseOrderRequest closes an existing pay order.
type CloseOrderRequest struct {
	TradeNo         string `json:"trade_no,omitempty"`
	MerchantOrderNo string `json:"merchant_order_no,omitempty"`
	TradeType       int    `json:"trade_type,omitempty"`
}

// QueryOrderRequest queries a pay-in or refund order.
type QueryOrderRequest struct {
	TradeNo         string `form:"trade_no,optional"`
	MerchantOrderNo string `form:"merchant_order_no,optional"`
	TradeType       int    `form:"trade_type,optional"`
}

// WithdrawPayee is the encrypted payee object for withdraw requests.
type WithdrawPayee struct {
	AccountType        int    `json:"account_type"`
	AccountName        string `json:"account_name"`
	AccountNo          string `json:"account_no"`
	AccountOrgCode     string `json:"account_org_code,omitempty"`
	AccountOrgName     string `json:"account_org_name,omitempty"`
	MerchantUserID     string `json:"merchant_user_id,omitempty"`
	IdentityNo         string `json:"identity_no,omitempty"`
	Phone              string `json:"phone,omitempty"`
	CountryCode        string `json:"country_code,omitempty"`
	AppID              string `json:"app_id,omitempty"`
	ProviderUID        string `json:"provider_uid,omitempty"`
	UnionID            string `json:"union_id,omitempty"`
	VerificationStatus int    `json:"verification_status,omitempty"`
}

// WithdrawRequest creates a withdraw order.
type WithdrawRequest struct {
	MerchantOrderNo string        `json:"merchant_order_no"`
	Amount          string        `json:"amount"`
	CurrencyCode    string        `json:"currency_code"`
	NotifyURL       string        `json:"notify_url,omitempty"`
	Subject         string        `json:"subject,omitempty"`
	Description     string        `json:"description,omitempty"`
	ClientIP        string        `json:"client_ip,omitempty"`
	RegionCode      string        `json:"region_code,omitempty"`
	SubjectType     int           `json:"subject_type,omitempty"`
	Payee           WithdrawPayee `json:"payee"`
	Extra           string        `json:"extra,omitempty"`
}

// QueryWithdrawRequest queries a withdraw order.
type QueryWithdrawRequest struct {
	TradeNo         string `form:"trade_no,optional"`
	MerchantOrderNo string `form:"merchant_order_no,optional"`
	ProviderOrderNo string `form:"provider_order_no,optional"`
}

// OrderResponse is the Open Pay order response.
type OrderResponse struct {
	TradeNo         string `json:"trade_no"`
	MerchantOrderNo string `json:"merchant_order_no"`
	ProviderOrderNo string `json:"provider_order_no"`
	TradeType       int    `json:"trade_type"`
	Status          int    `json:"status"`
	StatusLabel     string `json:"status_label"`
	Amount          string `json:"amount"`
	CurrencyCode    string `json:"currency_code"`
	FeeAmount       string `json:"fee_amount"`
	SettleAmount    string `json:"settle_amount"`
	PaymentURL      string `json:"payment_url"`
	FailReason      string `json:"fail_reason"`
	CreatedAt       string `json:"created_at"`
	ExpiredAt       string `json:"expired_at"`
}

// PayNotify is the common YoPay merchant notification payload.
type PayNotify struct {
	NotifyType      string `json:"notify_type"`
	TradeNo         string `json:"trade_no"`
	MerchantOrderNo string `json:"merchant_order_no"`
	TradeType       int    `json:"trade_type"`
	Status          int    `json:"status"`
	StatusLabel     string `json:"status_label"`
	Amount          string `json:"amount"`
	CurrencyCode    string `json:"currency_code"`
	FeeAmount       string `json:"fee_amount"`
	ProviderOrderNo string `json:"provider_order_no"`
	CompletedAt     string `json:"completed_at"`
}
