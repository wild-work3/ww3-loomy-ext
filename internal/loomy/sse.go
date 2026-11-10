package loomy

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"wild-work3/loomy-ext/internal/protocol/chat"
	"wild-work3/loomy-ext/internal/protocol/errkind"
)

// Emitter 是流式事件出口（与 plugin.Emit 同形）。
type Emitter func(event string, payload any) error

// ParseStream 解析上游 OpenAI SSE，逐帧 emit 增量事件。
//
// 上游就是标准 OpenAI SSE，无需签名/加密；这里负责：
//   - 把 delta.reasoning_content → reasoning.delta
//   - 把 delta.content → text.delta
//   - 把 delta.tool_calls → tool_call.delta（index 用 float64，匹配 chat.Accumulator）
//   - 记录末帧 usage 与 finish_reason（由调用方统一收尾 emit）
//
// finish_reason / usage / completed 不在此处 emit，由 worker 统一发出。
func ParseStream(r io.Reader, emit Emitter, model string) (*chat.Usage, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)

	var usage *chat.Usage
	var finish string
	sawDone := false
	// sniff 收集「非 data 行」的开头片段。
	//
	// 动机：Loomy 的鉴权失效是 **HTTP 200 + body {"code":"100002",...}**（不是 SSE，也不是 4xx）。
	// 若只按 SSE 解析，这种响应会被整体跳过，worker 就会报「成功但零内容」——
	// 静默失败比报错危险得多，故这里留一个嗅探窗口，全程无有效帧时按业务码归类。
	var sniff strings.Builder
	const sniffLimit = 8 << 10
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			if sniff.Len() < sniffLimit {
				sniff.WriteString(line)
				sniff.WriteByte('\n')
			}
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		if payload == "[DONE]" {
			sawDone = true
			break
		}
		var ch sseChunk
		if err := json.Unmarshal([]byte(payload), &ch); err != nil {
			// 非 JSON 帧（心跳/噪声）跳过。
			continue
		}
		if ch.Error != nil && ch.Error.Message != "" {
			kind := Classify(ch.Error.StatusCode(), ch.Error.Message)
			return nil, "", newErr(kind, ch.Error.StatusCode(), ch.Error.Message)
		}
		if len(ch.Usage) > 0 {
			var raw map[string]any
			if json.Unmarshal(ch.Usage, &raw) == nil && len(raw) > 0 {
				usage = usageOf(raw)
			}
		}
		for _, c := range ch.Choices {
			if c.Delta.ReasoningContent != "" || c.Delta.Reasoning != "" {
				text := c.Delta.ReasoningContent
				if text == "" {
					text = c.Delta.Reasoning
				}
				if err := emit("reasoning.delta", map[string]any{"content": text}); err != nil {
					return nil, "", err
				}
			}
			if c.Delta.Content != "" {
				if err := emit("text.delta", map[string]any{"content": c.Delta.Content}); err != nil {
					return nil, "", err
				}
			}
			for _, tc := range c.Delta.ToolCalls {
				fields := map[string]any{"index": float64(tc.Index)}
				if tc.ID != "" {
					fields["id"] = tc.ID
				}
				if tc.Type != "" {
					fields["type"] = tc.Type
				}
				if tc.Function.Name != "" {
					fields["name"] = tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					fields["arguments_fragment"] = tc.Function.Arguments
				}
				if err := emit("tool_call.delta", fields); err != nil {
					return nil, "", err
				}
			}
			if c.FinishReason != "" {
				finish = c.FinishReason
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, ErrIdleTimeout) {
			return nil, "", newErr(errkind.IdleTimeout, 0, "上游流空闲超时（无数据）")
		}
		return nil, "", newErr(errkind.Truncated, 0, "流读取中断: "+err.Error())
	}
	_ = sawDone
	// 全程无有效帧：可能整段就是个业务错误信封（HTTP 200 + code 100002）。
	if usage == nil && finish == "" && !sawDone {
		if body := strings.TrimSpace(sniff.String()); body != "" && strings.HasPrefix(body, "{") {
			if k := businessErrKind(body); k != "" {
				return nil, "", newErr(k, 0, truncate(body, 200))
			}
		}
	}
	return usage, finish, nil
}

type sseChunk struct {
	Error   *sseError   `json:"error"`
	Choices []sseChoice `json:"choices"`
	// Usage 保留原始对象（不解析成结构体）：上游的缓存计量藏在
	// prompt_tokens_details / cache_read_input_tokens 等**渠道族各异**的键里，
	// 用结构体接收未知键会被静默丢弃，面板缓存利用率恒为「—」。
	Usage json.RawMessage `json:"usage"`
}

type sseError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    any    `json:"code"`
	Status  int    `json:"status"`
}

// StatusCode 尽力从错误体推断 HTTP 状态。
func (e *sseError) StatusCode() int {
	if e == nil {
		return 0
	}
	if e.Status > 0 {
		return e.Status
	}
	if n, ok := e.Code.(float64); ok && n > 0 {
		return int(n)
	}
	return 0
}

type sseChoice struct {
	Delta struct {
		Content          string    `json:"content"`
		ReasoningContent string    `json:"reasoning_content"`
		Reasoning        string    `json:"reasoning"`
		ToolCalls        []sseTool `json:"tool_calls"`
	} `json:"delta"`
	FinishReason string `json:"finish_reason"`
}

type sseTool struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// usageOf 把上游原始 usage 对象转成协议用量（W3-34 统一口径）。
//
// 上游是 OpenAI 兼容形态，但**缓存字段渠道族各异**（prompt_tokens_details.cached_tokens /
// cache_read_input_tokens / cache_creation_input_tokens…），取数统一走 chat.CacheFromMap，
// 与 main/protocol 的优先级逐条一致。token 三维带 reported 标记：值来自上游同一对象，
// 明确 0 也是有效实报。
func usageOf(raw map[string]any) *chat.Usage {
	u := &chat.Usage{
		PromptTokens:     intOf(raw["prompt_tokens"]),
		CompletionTokens: intOf(raw["completion_tokens"]),
		TotalTokens:      intOf(raw["total_tokens"]),
	}
	// 上游没给 total 时本地相加——那是推导值，不能标成实报（W3-34）。
	derived := u.TotalTokens == 0 && (u.PromptTokens > 0 || u.CompletionTokens > 0)
	if derived {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	u.Cache = chat.CacheFromMap(raw)
	u.MarkReported()
	if derived {
		u.TotalReported = false
	}
	return u
}

// intOf 取数值字段（JSON 数字统一是 float64）；缺失/非数值按 0。
func intOf(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}
