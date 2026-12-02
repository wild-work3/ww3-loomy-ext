package loomy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// 包内短别名：签到/积分路径的状态判定需要频繁比对，用全名会把代码读成噪声。
const (
	errSessionDead = errkind.SessionDead
	errSoftRate    = errkind.SoftRate
	errClient      = errkind.Client
)

// Error 是渠道层的结构化错误（替换旧版的 provider.Error）。
type Error struct {
	Kind   errkind.Kind
	Status int
	Msg    string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

// newErr 构造结构化错误。
func newErr(kind errkind.Kind, status int, msg string) *Error {
	return &Error{Kind: kind, Status: status, Msg: msg}
}

// AsError 提取 *Error，否则包装为 kind。
func AsError(err error, kind errkind.Kind) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return newErr(errkind.Cancel, 0, err.Error())
	}
	return newErr(kind, 0, err.Error())
}

// hardMarkers 余额/积分不足关键词。
var hardMarkers = []string{
	"积分不足", "额度不足", "余额不足", "积分用完", "额度用尽",
	"insufficient credit", "no credit", "credit exhausted", "out of credit",
	"quota exceeded", "quota exhaust", "payment required",
}

// codeMarker 判断 body 里是否出现某个业务码（要求 body 已小写化）。
//
// 上游业务码出现在 `"code":"100002"` 或 `"code":100002` 两种形态，
// 故用带引号/不带引号两种上下文匹配，避免把 "1000020" 之类的长数字误判。
func codeMarker(lower string, code string) bool {
	if lower == "" || code == "" {
		return false
	}
	if strings.Contains(lower, `"`+code+`"`) {
		return true
	}
	// 数字形态：`"code":100002` —— 前后必须是非数字边界。
	for _, prefix := range []string{`"code":`, `"code" :`} {
		idx := 0
		for {
			i := strings.Index(lower[idx:], prefix)
			if i < 0 {
				break
			}
			pos := idx + i + len(prefix)
			rest := strings.TrimLeft(lower[pos:], " ")
			if strings.HasPrefix(rest, code) {
				after := rest[len(code):]
				if after == "" || !isDigit(after[0]) {
					return true
				}
			}
			idx = pos
		}
	}
	return false
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// businessErrKind 识别"HTTP 200 + 业务码"形态的失败（Loomy 的鉴权失效就是这样返回的）。
// 返回空串表示不是已知业务错误。
func businessErrKind(body string) errkind.Kind {
	lower := strings.ToLower(body)
	// 100002 登录态失效；020002 会话校验失败（源码 AUTH_ERROR_CODES）。
	if codeMarker(lower, "100002") || codeMarker(lower, "020002") {
		return errkind.SessionDead
	}
	if strings.Contains(lower, "model_not_found") {
		return errkind.BadParams
	}
	return ""
}

// Classify 包级分类。
//
// ⚠️ 顺序关键：上游把**鉴权失效塞在 HTTP 200** 里（{"code":"100002"}），
// 所以业务码判定必须排在状态码判定之前（对齐 AGENTS §6.25）。
func Classify(status int, body string) errkind.Kind {
	if k := businessErrKind(body); k != "" {
		return k
	}
	lower := strings.ToLower(body)

	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return errkind.SessionDead
	}
	if status == http.StatusPaymentRequired {
		return errkind.HardCredit
	}
	// 429 优先于 hardMarkers（§6.15）。
	if status == http.StatusTooManyRequests {
		return errkind.SoftRate
	}
	for _, m := range hardMarkers {
		if strings.Contains(lower, m) {
			return errkind.HardCredit
		}
	}
	if strings.Contains(lower, "rate limit") || strings.Contains(lower, "too many requests") || strings.Contains(lower, "请求过于频繁") {
		return errkind.SoftRate
	}
	if status == http.StatusNotFound {
		return errkind.NotFound
	}
	if status >= 500 {
		return errkind.Server
	}
	if status >= 400 {
		switch {
		case strings.Contains(body, "messages 不能为空"):
			return errkind.BadParams
		case strings.Contains(lower, "context length"), strings.Contains(lower, "too long"), strings.Contains(lower, "tokens exceed"):
			return errkind.PromptTooLong
		case strings.Contains(lower, "invalid image"), strings.Contains(lower, "image_url"):
			return errkind.ImageInvalid
		case strings.Contains(lower, "content policy"), strings.Contains(lower, "sensitive"):
			return errkind.ContentBlocked
		}
		return errkind.BadParams
	}
	return ""
}

// kindOfNetErr 把底层网络错误归类。
func kindOfNetErr(err error) errkind.Kind {
	if err == nil {
		return errkind.Server
	}
	if errors.Is(err, context.Canceled) {
		return errkind.Cancel
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrIdleTimeout) {
		return errkind.IdleTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errkind.IdleTimeout
	}
	return errkind.Conn
}

// truncate rune 安全截断。
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	rs := []rune(s)
	if len(rs) <= n {
		return s
	}
	return string(rs[:n])
}
