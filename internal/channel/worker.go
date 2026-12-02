package channel

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"wild-work3/loomy-ext/internal/loomy"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/plugin"
)

// generate 实现 chat.generate 流式对话。
func (d *Daemon) generate(ctx context.Context, raw Raw, emit plugin.Emit) (Raw, *Err) {
	var req chat.GenerateRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "请求体解析失败: %v", err)
	}
	cfg := channelConfig(raw)
	cfg = mergeConfig(cfg, req)

	a, rerr := d.account(ctx, cfg, req.AccountUID)
	if rerr != nil {
		return nil, errf(rerr.Kind, scopeOfKind(rerr.Kind), "%s", rerr.Msg)
	}
	client := d.client(cfg)

	body, err := buildUpstreamBody(&req)
	if err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "构造上游请求失败: %v", err)
	}

	start := time.Now()
	rc, status, respBody, err := client.ChatStream(ctx, a, body)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		}
		e := loomy.AsError(err, errkind.Server)
		d.recordChat(a, req.Model, false, e.Kind, nil, 0, time.Since(start))
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "上游请求失败: %s", e.Msg)
	}
	if rc == nil {
		kind := loomy.Classify(status, string(respBody))
		e := loomy.AsError(errFromStatus(status, respBody), kind)
		d.recordChat(a, req.Model, false, kind, nil, 0, time.Since(start))
		return nil, errf(kind, scopeOfKind(kind), "上游返回 %d: %s", status, e.Msg)
	}
	defer rc.Close()

	// 首 token 计时：包一层 emitter，第一次收到任何增量事件时记下耗时。
	firstTokenMs := 0
	seen := false
	wrapped := func(event string, payload any) error {
		if !seen && (event == "text.delta" || event == "reasoning.delta" || event == "tool_call.delta") {
			seen = true
			firstTokenMs = int(time.Since(start).Milliseconds())
		}
		return emit(event, payload)
	}

	usage, finish, perr := loomy.ParseStream(rc, loomy.Emitter(wrapped), req.Model)
	if perr != nil {
		if errors.Is(perr, context.Canceled) || ctx.Err() != nil {
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		}
		e := loomy.AsError(perr, errkind.Server)
		if errors.Is(perr, loomy.ErrIdleTimeout) {
			e = loomy.AsError(perr, errkind.IdleTimeout)
		}
		d.recordChat(a, req.Model, false, e.Kind, usage, firstTokenMs, time.Since(start))
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "流式读取失败: %s", e.Msg)
	}

	if finish == "" {
		finish = "stop"
	}
	_ = emit("finish_reason", map[string]any{"reason": finish})
	if usage == nil {
		usage = &chat.Usage{}
	}
	usage.FirstTokenMs = int64(firstTokenMs)
	_ = emit("usage", usage)
	_ = emit("completed", map[string]any{})

	d.recordChat(a, req.Model, true, "", usage, firstTokenMs, time.Since(start))
	return mustJSON(usage), nil
}

// buildUpstreamBody 构造上游 JSON 请求体。
//
// 与 raccoon 的关键差别：**保留 reasoning_effort**。
// Loomy 的上游接受档位（并在 client.projectEffort 里投影成官方三件套方言），
// 而 raccoon 的上游是「默认即最深思考」，下发档位只会削弱，故那边删除。
func buildUpstreamBody(req *chat.GenerateRequest) ([]byte, error) {
	m := map[string]any{}
	if len(req.Extra) > 0 {
		if err := json.Unmarshal(req.Extra, &m); err != nil {
			return nil, err
		}
	}
	delete(m, "channel_config")
	delete(m, "account_uid")
	delete(m, "conversation_id")
	// thinking 是渠道协议字段，上游不认识；档位统一由 reasoning_effort 表达
	// （projectEffort 会据此生成 enable_thinking / chat_template_kwargs）。
	delete(m, "thinking")

	m["model"] = req.Model
	m["messages"] = req.Messages
	m["stream"] = true
	if len(req.Tools) > 0 {
		m["tools"] = req.Tools
	}
	if req.ToolChoice != nil {
		m["tool_choice"] = req.ToolChoice
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if req.MaxTokens != nil {
		m["max_tokens"] = *req.MaxTokens
	}
	// 档位：请求级字段优先（Extra 里可能已有同名键，按字段值覆盖以保持单一来源）。
	//
	// 只在客户端**显式**给了档位时下发。`Thinking bool` 的零值与「显式关闭」不可区分，
	// 拿它推断档位会把「没表达」误判成「要关思考」（而本模型是强制思考型，
	// 三件套也关不彻底），故不参与推导。
	if e := strings.TrimSpace(req.ReasoningEffort); e != "" {
		m["reasoning_effort"] = e
	}
	if _, ok := m["stream_options"]; !ok {
		m["stream_options"] = map[string]any{"include_usage": true}
	}
	return json.Marshal(m)
}

// errFromStatus 把上游非 200 响应转为可分类错误。
func errFromStatus(status int, body []byte) error {
	msg := string(body)
	var env struct {
		Code    any    `json:"code"`
		Message string `json:"message"`
		Msg     string `json:"msg"`
		Desc    string `json:"desc"`
	}
	if json.Unmarshal(body, &env) == nil {
		switch {
		case env.Message != "":
			msg = env.Message
		case env.Msg != "":
			msg = env.Msg
		case env.Desc != "":
			msg = env.Desc
		}
	}
	return &loomy.Error{Kind: loomy.Classify(status, msg), Status: status, Msg: msg}
}

// recordChat 记录一次对话统计（fail-open）。
func (d *Daemon) recordChat(a *loomy.Auth, model string, ok bool, kind errkind.Kind, usage *chat.Usage, firstTokenMs int, dtime time.Duration) {
	if d.stat == nil {
		return
	}
	rec := statRecord{
		Kind:  "chat",
		OK:    ok,
		Model: model,
		Time:  dtime,
	}
	if a != nil {
		rec.Account = a.UID
		rec.Region = a.RegionOf()
	}
	if kind != "" {
		rec.ErrKind = kind
	}
	rec.FirstTokenMs = firstTokenMs
	if usage != nil {
		rec.PromptTokens = usage.PromptTokens
		rec.CompletionTokens = usage.CompletionTokens
		rec.TotalTokens = usage.TotalTokens
		rec.PromptReported = usage.PromptReported
		rec.CompletionReported = usage.CompletionReported
		rec.TotalReported = usage.TotalReported
		if usage.Cache != nil {
			rec.CachedTokens = usage.Cache.Cached
			rec.CachedReported = usage.Cache.CachedReported
		}
		if rec.FirstTokenMs == 0 && usage.FirstTokenMs > 0 {
			rec.FirstTokenMs = int(usage.FirstTokenMs)
		}
	} else {
		rec.PromptTokens = -1
		rec.CompletionTokens = -1
		rec.TotalTokens = -1
	}
	d.appendStat(rec)
}
