package yopay

// BillsRequest queries merchant-visible wallet bill entries.
type BillsRequest struct {
	Page                 int    `form:"page,optional"`
	PageSize             int    `form:"page_size,optional"`
	AccountTransactionID string `form:"account_transaction_id,optional"`
	SourceBizNo          string `form:"source_biz_no,optional"`
	BizType              *int   `form:"biz_type,optional"`
	Direction            *int   `form:"direction,optional"`
	CurrencyCode         string `form:"currency_code,optional"`
}

// BillItem is an Open bill item. It intentionally excludes internal IDs.
type BillItem struct {
	AccountTransactionID string `json:"account_transaction_id"`
	SourceBizNo          string `json:"source_biz_no"`
	SourceType           string `json:"source_type"`
	SourceTypeLabel      string `json:"source_type_label"`
	BizType              int    `json:"biz_type"`
	BizTypeLabel         string `json:"biz_type_label"`
	TxnType              string `json:"txn_type"`
	Direction            int    `json:"direction"`
	DirectionLabel       string `json:"direction_label"`
	Amount               string `json:"amount"`
	BeforeAmount         string `json:"before_amount"`
	BalanceAfter         string `json:"balance_after"`
	CurrencyCode         string `json:"currency_code"`
	Remark               string `json:"remark"`
	OccurredAt           string `json:"occurred_at"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
}

// BillsResponse is the paginated bill list response.
type BillsResponse struct {
	Total    int        `json:"total"`
	Page     int        `json:"page"`
	PageSize int        `json:"page_size"`
	List     []BillItem `json:"list"`
}
