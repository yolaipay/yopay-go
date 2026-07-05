package yopay

// CodeResp is the standard YoPay response envelope shape.
type CodeResp[T any] struct {
	Code int    `json:"code"`
	Msg  string `json:"msg"`
	Data T      `json:"data"`
}
