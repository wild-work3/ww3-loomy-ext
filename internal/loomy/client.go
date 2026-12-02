package loomy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
)

// Client 讯飞 Loomy 上游客户端。
// 与既有渠道不同，本渠道不做登录编排（凭据由「从本机客户端导入」或手工粘贴得到），
// 且**无 refresh 端点**：session 到期需重新导入。
type Client struct {
	HTTP *http.Client
	// StreamHTTP 专供对话流式请求：**无总超时**。
	//
	// 为什么必须分开：http.Client.Timeout 是整请求上限（计时器在 Do() 返回后继续跑，
	// 直到 body 读完），而 SSE 整个生成期都在读 body —— 长思考请求会被从流中间掐断。
	// 2026-09-24 实测两次中断都恰好 120.00s（= config.upstream.timeout_seconds），
	// 客户端表现为「突然无响应」。空闲兜底改由 IdleReader 承担。
	StreamHTTP *http.Client
	// IdleTimeout 流式空闲超时：连续该时长读不到任何字节即判上游卡死。
	// 0 = 用 DefaultIdleTimeout。
	IdleTimeout time.Duration

	// liveMu 保护 liveIDs（动态目录缓存）——与 raccoon 同款缺陷的修复：
	// ChatStream 本地校验模型名时若**只查静态表**，上游新增的模型会被误拒，
	// 而它正被 /models 正常透出（后者读动态目录）⇒「面板列出却调不动」。
	liveMu  sync.RWMutex
	liveIDs map[string]bool

	// Base 网关基址（默认 GatewayBase）；测试注入 httptest 假上游用，生产不设。
	Base string
}

// DefaultIdleTimeout 流式空闲超时默认值。
//
// 实测正常请求 8~13s 完成（同一模型），故 90s 足够宽松——只拦「真的一个字节都不出」。
const DefaultIdleTimeout = 90 * time.Second

// NewClient 按渠道配置构造客户端；非流式超时取 cfg.TimeoutDur()，流式无总超时。
func NewClient(cfg Config) *Client {
	timeout := cfg.TimeoutDur()
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	return &Client{
		HTTP:        &http.Client{Timeout: timeout, Transport: newTransport(cfg)},
		StreamHTTP:  &http.Client{Transport: newTransport(cfg)},
		IdleTimeout: DefaultIdleTimeout,
		Base:        strings.TrimSpace(cfg.BaseURL),
	}
}

// newTransport 出厂 Transport：禁 h2 + Dial/keepalive + TLS 握手 + ResponseHeaderTimeout。
//
// ⚠️ StreamHTTP 无总超时后**必须**有 ResponseHeaderTimeout 兜底，
// 否则连响应头都等不到就会无限挂住。
func newTransport(cfg Config) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper), // 强制 HTTP/1.1
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	if pu, err := parseProxy(cfg.Proxy); err == nil && pu != nil {
		tr.Proxy = http.ProxyURL(pu)
	}
	return tr
}

func parseProxy(p string) (*url.URL, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil, nil
	}
	u, err := url.Parse(p)
	if err != nil || u.Host == "" {
		return nil, newErr(errkind.BadParams, 0, "代理地址非法: "+p)
	}
	return u, nil
}

// baseURL 生效的网关基址。
func (c *Client) baseURL() string {
	if b := strings.TrimRight(strings.TrimSpace(c.Base), "/"); b != "" {
		return b
	}
	return GatewayBase
}

// httpClient 返回非流式调用用的客户端（models/points 的 do()）。
func (c *Client) httpClient() *http.Client {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 180 * time.Second, Transport: newTransport(Config{})}
	}
	return c.HTTP
}

// streamClient 返回流式调用用的客户端（无总超时，回落 HTTP 保证 nil 安全）。
func (c *Client) streamClient() *http.Client {
	if c.StreamHTTP == nil {
		c.StreamHTTP = &http.Client{Transport: newTransport(Config{})}
	}
	return c.StreamHTTP
}

// idleTimeout 生效的空闲超时（未注入时用默认值）。
func (c *Client) idleTimeout() time.Duration {
	if c.IdleTimeout <= 0 {
		return DefaultIdleTimeout
	}
	return c.IdleTimeout
}

// sessionOf 读取凭据里的 session（nil 安全）。
//
// nil Auth 必须安全：签到/余额这类路径可能在「账号刚被移除」时被调度器调用，
// 旧写法直接取字段会空指针 panic。
func sessionOf(a *Auth) string {
	if a == nil {
		return ""
	}
	return strings.TrimSpace(a.AccessToken)
}

// traceparent 生成 W3C traceparent；官方源码注释实测：**缺这个头 chat/completions 会挂死到超时**。
func traceparent() string {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00-" + strings.Repeat("0", 32) + "-" + strings.Repeat("0", 16) + "-01"
	}
	return "00-" + hex.EncodeToString(b[:16]) + "-" + hex.EncodeToString(b[16:]) + "-01"
}

// applyAuth 写鉴权与追踪头（官方客户端 session 模式是 token 头 + Authorization **双写**）。
func applyAuth(req *http.Request, a *Auth) {
	tok := sessionOf(a)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("token", tok)
	req.Header.Set("traceparent", traceparent())
	req.Header.Set("loomy-version", AppVersion)
	req.Header.Set("Accept", "application/json")
}

// do 发一次带鉴权的非流式请求。
func (c *Client) do(ctx context.Context, method, url string, a *Auth, body []byte) (*http.Response, []byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	applyAuth(req, a)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp, raw, rerr
}

// ---------------------------------------------------------------------------
// 凭据
// ---------------------------------------------------------------------------

// RefreshToken 上游**没有 refresh 端点**（客户端登录时请求 14 天有效期的 session）。
//
// 因此这里返回明确错误，让调用方走 session_dead 分支提示用户重新导入，
// 而不是发出一个必然失败的请求。渠道层的 accounts.refresh 不走这里（见 daemon）。
func (c *Client) RefreshToken(_ context.Context, _ *Auth) error {
	return &Error{
		Kind: errkind.SessionDead, Status: 0,
		Msg: "loomy: 上游无 refresh 端点（session 有效期 14 天），请在面板重新「从本机客户端导入」或粘贴新 session",
	}
}

// ---------------------------------------------------------------------------
// 推理
// ---------------------------------------------------------------------------

// ChatStream 发起流式对话。
//
// 返回 (rc, status, respBody, err)：
//   - 成功：rc 非 nil（已包空闲看门狗），status=200；
//   - 上游非 200：rc=nil，status=真实状态码，respBody=错误体（调用方先判 rc）；
//   - 传输层失败：rc=nil，err 非 nil。
func (c *Client) ChatStream(ctx context.Context, a *Auth, body []byte) (rc io.ReadCloser, status int, respBody []byte, err error) {
	// core 可能以 "loomy/<id>" 形式下发，上游只认裸 id：先剥前缀再校验，并把裸 id 写回请求体。
	if m := TrimModel(modelOf(body)); m != "" {
		if !c.knownModel(m) {
			// 一次性进程（call 形态）里 liveIDs 是空的：静态表未命中时先拉一次动态目录再判，
			// 否则 models.list 透出的动态模型（如 spark-x2.6）会被本地 400 误杀。
			// 目录拉取失败则放行：无法证实未知，且上游不可用时请求本来就会失败。
			if _, ferr := c.FetchModels(ctx, a); ferr == nil && !c.knownModel(m) {
				return nil, http.StatusBadRequest, []byte(unknownModelBody(m)), nil
			}
		}
		body = withModel(body, m)
	}
	projected := projectEffort(body)
	logReasoningOnce(body, projected)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+EpChat, bytes.NewReader(projected))
	if err != nil {
		return nil, 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	applyAuth(req, a)
	// 用无总超时的 client：长思考请求不受整请求上限约束（见 Client.StreamHTTP）。
	resp, err := c.streamClient().Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return nil, resp.StatusCode, raw, nil
	}
	// 空闲看门狗兜底：连续 idleTimeout 读不到字节即判上游卡死并关掉 body。
	return NewIdleReader(resp.Body, c.idleTimeout()), resp.StatusCode, nil, nil
}

// loomyEfforts 上游 /models 声明的档位（2026-09-22 实测 8 个模型一致，default=low）。
var loomyEfforts = []string{"none", "low", "medium", "high", "xhigh"}

// effortRank 档位从低到高。off 与 none 同档（都表示关闭）；minimal/max/ultra 是
// 客户端可能发但上游不认的档位，只参与比较、不会下发。
var effortRank = map[string]int{
	"off": 0, "none": 0, "minimal": 1, "low": 2, "medium": 3,
	"high": 4, "xhigh": 5, "max": 6, "ultra": 7,
}

// clampEffort 把请求档位降到 loomyEfforts 内「≤ 请求」的最高档。
// 未知档位与「关闭」原样返回，交调用方按原语义处理。
func clampEffort(effort string) string {
	wantIdx, known := effortRank[strings.ToLower(strings.TrimSpace(effort))]
	if !known || wantIdx == 0 {
		return effort
	}
	best, bestIdx := "", -1
	for _, s := range loomyEfforts {
		if idx, ok := effortRank[s]; ok && idx <= wantIdx && idx > bestIdx {
			best, bestIdx = s, idx
		}
	}
	return best
}

// projectEffort 把顶层 `reasoning_effort` 投影成官方客户端的三件套方言，并按模型能力降级档位。
//
// 官方形态（桌面版 `llm-completion.js` 实测）：
//
//	{ reasoning_effort, enable_thinking, chat_template_kwargs: { enable_thinking } }
//
// 档位降级：上游 `/models` 为每个模型声明 `reasoning_efforts`（实测 8 个模型一致，均为
// none/low/medium/high/xhigh，default=low）。客户端可能发上游不认的档位（minimal/max/ultra），
// 上游虽不报错，但会静默按默认档处理，让用户以为档位生效 —— 故先 clampEffort 到该表内的档位。
//
// 只在客户端确实表达了档位时才补字段（未表达时保持原样，不替客户端做决定）。
func projectEffort(body []byte) []byte {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	raw, ok := obj["reasoning_effort"]
	if !ok {
		return body
	}
	effort, _ := raw.(string)
	effort = strings.TrimSpace(effort)
	if effort == "" {
		return body
	}
	effort = clampEffort(effort)
	on := effort != "none"
	obj["reasoning_effort"] = effort
	obj["enable_thinking"] = on
	if _, exists := obj["chat_template_kwargs"]; !exists {
		obj["chat_template_kwargs"] = map[string]any{"enable_thinking": on}
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// logReasoningOnce 记一行档位日志（对齐 qoder 三渠道的排障约定）。
//
// 动机：Loomy 的档位此前完全静默 —— 实测时无法判断
// 「客户端表达了什么 / 投影后下发什么」，只能靠抓包。这里补上最终生效值。
func logReasoningOnce(orig, projected []byte) {
	var before, after struct {
		Model           string `json:"model"`
		ReasoningEffort string `json:"reasoning_effort"`
	}
	if err := json.Unmarshal(orig, &before); err != nil {
		return
	}
	if err := json.Unmarshal(projected, &after); err != nil {
		return
	}
	if before.ReasoningEffort == "" && after.ReasoningEffort == "" {
		return // 客户端未表达且投影不动：无信息量，不打日志
	}
	Logf("loomy reasoning: model=%q in=%q out=%q", before.Model, before.ReasoningEffort, after.ReasoningEffort)
}

// Logf 是包级日志出口（由 channel 层注入，nil 时静默）。
var Logf = func(format string, a ...any) {}

// modelOf 取请求体里的 model。
func modelOf(body []byte) string {
	var probe struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return ""
	}
	return strings.TrimSpace(probe.Model)
}

// withModel 把请求体里的 model 改写为裸 id（剥掉渠道前缀）；失败时原样返回。
func withModel(body []byte, model string) []byte {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	obj["model"] = model
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// unknownModelBody 未知模型的本地 400（上游会静默回落默认模型，故本地拒绝）。
func unknownModelBody(m string) string {
	b, _ := json.Marshal(map[string]any{"error": map[string]any{
		"message": fmt.Sprintf("loomy: 未知模型 %q。上游对未知模型会静默回落到默认模型，故本地直接拒绝；可用模型见 models.list", m),
		"type":    "invalid_request_error",
		"code":    "model_not_found",
	}})
	return string(b)
}

// ---------------------------------------------------------------------------
// 模型与费率
// ---------------------------------------------------------------------------

type loomyModel struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	ContextLength          int64    `json:"context_length"`
	MaxOutputTokens        int64    `json:"max_output_tokens"`
	ReasoningEfforts       []string `json:"reasoning_efforts"`
	DefaultReasoningEffort string   `json:"default_reasoning_effort"`
	Capabilities           struct {
		Reasoning       bool     `json:"reasoning"`
		Vision          bool     `json:"vision"`
		FunctionCalling bool     `json:"function_calling"`
		InputModalities []string `json:"input_modalities"`
	} `json:"capabilities"`
}

// modelsResp /models 信封：只保留被消费的字段。
type modelsResp struct {
	Data []loomyModel `json:"data"`
}

// fetchModels 拉取上游模型目录。
func (c *Client) fetchModels(ctx context.Context, a *Auth) (*modelsResp, error) {
	resp, raw, err := c.do(ctx, http.MethodGet, c.baseURL()+EpModels, a, nil)
	if err != nil {
		return nil, newErr(kindOfNetErr(err), 0, err.Error())
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &Error{
			Kind: Classify(resp.StatusCode, string(raw)), Status: resp.StatusCode, Msg: truncate(string(raw), 300),
		}
	}
	// 上游鉴权失效是 HTTP 200 + 业务码（100002），必须在解 JSON 前判。
	// 否则会先撞一个「cannot unmarshal object into data」的假形状错误，把 session_dead 误报成 server。
	if k := businessErrKind(string(raw)); k != "" {
		return nil, &Error{Kind: k, Status: resp.StatusCode, Msg: truncate(string(raw), 300)}
	}
	var out modelsResp
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, newErr(errkind.Server, resp.StatusCode,
			fmt.Sprintf("loomy 模型目录解析失败: %v (%s)", err, truncate(string(raw), 200)))
	}
	if len(out.Data) == 0 {
		return nil, newErr(errkind.Server, resp.StatusCode, "loomy 模型目录为空")
	}
	// 记下目录里的模型名，供 ChatStream 的本地校验取并集（同 raccoon）。
	ids := make([]string, 0, len(out.Data))
	for _, m := range out.Data {
		if id := strings.TrimSpace(m.ID); id != "" {
			ids = append(ids, id)
		}
	}
	c.rememberLiveModels(ids...)
	return &out, nil
}

// knownModel 模型名是否可接受（ChatStream 的本地校验入口）。
//
// 判据 = KnownModel（静态表） ∪ 已拉取到的动态目录。
// 动态部分**必须**参与：models.list 透出的是动态目录（FetchModels 的结果），
// 只认静态表会导致「面板列出却调不动」。
func (c *Client) knownModel(id string) bool {
	if KnownModel(id) {
		return true
	}
	c.liveMu.RLock()
	ok := c.liveIDs[id]
	c.liveMu.RUnlock()
	return ok
}

// rememberLiveModels 记下动态目录里的模型名（单调扩大，只增不减）。
func (c *Client) rememberLiveModels(ids ...string) {
	c.liveMu.Lock()
	defer c.liveMu.Unlock()
	if c.liveIDs == nil {
		c.liveIDs = make(map[string]bool, len(ids))
	}
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			c.liveIDs[id] = true
		}
	}
}

// FetchModels 拉模型目录（档位直接取上游 reasoning_efforts —— 权威值）。
func (c *Client) FetchModels(ctx context.Context, a *Auth) ([]meta.ModelInfo, error) {
	resp, err := c.fetchModels(ctx, a)
	if err != nil {
		return nil, err
	}
	out := make([]meta.ModelInfo, 0, len(resp.Data))
	for _, m := range resp.Data {
		id := strings.TrimSpace(m.ID)
		if id == "" {
			continue
		}
		name := cleanName(m.Name)
		if name == "" {
			name = id
		}
		info := meta.ModelInfo{
			ID:   id,
			Name: name,
			Capabilities: meta.Capabilities2{
				Tools:     m.Capabilities.FunctionCalling,
				Vision:    m.Capabilities.Vision,
				Reasoning: m.Capabilities.Reasoning,
			},
			// 思考档位：直接透传上游 `reasoning_efforts`（权威值，W3-32）；
			// 未声明则 nil（不编造），默认档必须落在档位表内。
			Efforts:       meta.CleanEfforts(m.ReasoningEfforts),
			DefaultEffort: m.DefaultReasoningEffort,
		}
		// defaultEffort 必须落在 efforts 内，否则丢弃（同 minimax/zcode 口径）。
		if info.DefaultEffort != "" && !slices.Contains(info.Efforts, info.DefaultEffort) {
			info.DefaultEffort = ""
		}
		// meta.ModelInfo 的 Context 是 *int（0 = 未知，不要臆造）。
		if m.ContextLength > 0 {
			ctxLen := int(m.ContextLength)
			info.Context = &ctxLen
		}
		// 倍率（W3-60）：写在展示名里（`（x3.0）`），旧版 FetchModelPricing 的 priceFromName 同口径。
		// 解析不到倍率 → Explicit=false（面板显 unknown，不是免费）；解析到（含 0）→ Explicit=true。
		// ⚠️ 每轮必须取**新的**变量地址（2026-10-17 修复）：若 explicit 声明在循环外、每轮
		// &explicit 后在末尾复位，所有条目会共享同一个 bool 且末值恒 true，
		// 「解析不到 → 显示未知而不是免费」**静默失效**。按本条自己的解析结果取值。
		rate := priceFromName(m.Name)
		explicit := rate > 0
		info.Pricing = &meta.Pricing{Rate: rate, Explicit: &explicit}
		out = append(out, info)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// 额度 / 签到
// ---------------------------------------------------------------------------

type pointsRecord struct {
	Balance *int64 `json:"balance"`
	Points  *int64 `json:"points"`
	Data    struct {
		Balance *int64 `json:"balance"`
		// DailyBalance 每日积分池余量（按 dailyCycleDate 每日循环，扣分优先消耗该池）。
		DailyBalance *int64 `json:"dailyBalance"`
		// AvailableBalance 上游给出的可用总额 = Balance + DailyBalance（**仅 v1 面下发**）。
		AvailableBalance *int64 `json:"availableBalance"`

		CurrentBalance *int64 `json:"currentBalance"`
		RemainPoints   *int64 `json:"remainPoints"`
		TotalPoints    *int64 `json:"totalPoints"`
	} `json:"data"`
}

// UserResource 读积分记录接口的余额字段。
//
// 上游积分以「积分」为单位（推理响应里的 `usage.points_consumed` 即扣减量）。
// 端点在阶段 A 静态取证确认、字段名按宽松多候选解析；解析不到一律返回 0（宁缺勿错）。
func (c *Client) UserResource(ctx context.Context, a *Auth) (int64, error) {
	remain, _, err := c.UserResourceDetail(ctx, a)
	return remain, err
}

// UserResourceDetail 读余额与明细。
//
// 余额口径 = 上游 `availableBalance`（常规池 + 每日池），**不能只取 `balance`** ——
// 2026-09-23 实测该账号 `balance=15000 / dailyBalance=4800 / availableBalance=19800`，
// 只读 balance 会把每日积分整块漏掉（面板少显示、pool 路由口径偏低）。
func (c *Client) UserResourceDetail(ctx context.Context, a *Auth) (int64, []meta.ResourceItem, error) {
	resp, raw, err := c.do(ctx, http.MethodGet, c.baseURL()+EpPointsV1, a, nil)
	if err != nil {
		return 0, nil, newErr(kindOfNetErr(err), 0, err.Error())
	}
	if resp.StatusCode != http.StatusOK {
		return 0, nil, &Error{
			Kind: Classify(resp.StatusCode, string(raw)), Status: resp.StatusCode, Msg: truncate(string(raw), 300),
		}
	}
	// 上游可能返回 HTTP 200 + 业务错误码（同 100002 的形态）。
	if k := businessErrKind(string(raw)); k != "" {
		return 0, nil, &Error{Kind: k, Status: resp.StatusCode, Msg: truncate(string(raw), 300)}
	}
	var rec pointsRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return 0, nil, nil // 结构未知：不报错、不留余额（避免把账号误判为异常）
	}
	remain, items := parsePoints(rec)
	return remain, items, nil
}

// parsePoints 把上游积分响应拆成 (可消耗余额, 明细条目)。
//
// 上游把积分分成两个池：
//
//	balance       常规池（注册奖励 / 新手任务 / 充值，长期有效）
//	dailyBalance  每日池（每日循环发放，扣分优先消耗；ledger 里的 consumeSource=daily）
//
// 可用总额优先取上游的 `availableBalance`；该字段缺失（v2 面）时按两池相加兜底。
func parsePoints(rec pointsRecord) (int64, []meta.ResourceItem) {
	base := firstInt(rec.Data.Balance, rec.Balance, rec.Points,
		rec.Data.CurrentBalance, rec.Data.RemainPoints, rec.Data.TotalPoints)
	daily := rec.Data.DailyBalance
	if base == nil && daily == nil {
		return 0, nil
	}
	items := make([]meta.ResourceItem, 0, 2)
	if base != nil {
		v := float64(*base)
		items = append(items, meta.ResourceItem{Name: "积分", Total: &v, Remain: &v, Usable: true})
	}
	if daily != nil {
		// 每日池「当日有效」：上游**只下发数值、不下发到期时间**。
		//
		// 历史：旧实现用「今天」静态补一个到期日，等于编造一个到期时刻
		// （用户 2026-10-19 明确要求：上游没给就不显示，不要造）。现在留空串，
		// 前端「有效期」列自动隐藏该行，且不进「N 小时内到期」分桶。
		v := float64(*daily)
		items = append(items, meta.ResourceItem{
			Name:   "每日积分",
			Total:  &v,
			Remain: &v,
			Usable: true,
		})
	}
	if v := rec.Data.AvailableBalance; v != nil {
		return *v, items
	}
	var sum int64
	if base != nil {
		sum += *base
	}
	if daily != nil {
		sum += *daily
	}
	return sum, items
}

func firstInt(vals ...*int64) *int64 {
	for _, v := range vals {
		if v != nil {
			return v
		}
	}
	return nil
}
