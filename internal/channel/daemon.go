// Package channel 是 loomy-ext（讯飞 Loomy）渠道插件的实现：控制面 + 会话面同一份方法表。
//
// 运行形态：`call` 一次性（stdin 一条 invoke → 事件 + result → 退出）
// 与 `stdio` 常连；core 一律用 call，无常驻进程。
package channel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"wild-work3/loomy-ext/internal/loomy"
	"github.com/wild-work3/ww3-protocol/authflow"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
	"github.com/wild-work3/ww3-protocol/plugin"
	"github.com/wild-work3/ww3-protocol/stat"
)

// PluginID 是插件 ID（模型命名空间前缀同为 loomy）。
const PluginID = loomy.ChannelName

// Log 是插件进程级日志器（main 里初始化；nil 时静默）。
var Log *cli.Logger

// Manifest 返回插件清单。
func Manifest() meta.Manifest {
	return meta.Manifest{
		ID:              PluginID,
		Name:            "讯飞 Loomy（loomy）",
		DefaultChannels: []meta.DefaultChannel{{ID: PluginID, Name: "Loomy", Config: map[string]any{}}},
		Version:         "1.0.1",
		Protocol:        meta.ProtocolRng{Min: 1, Max: 1},
		Execution: meta.Execution{
			Control:      plugin.ModeCall,
			Conversation: plugin.ModeCall,
			MaxWorkers:   4,
			// 上游会话是 14 天有效期的 session（无 refresh 端点），无短时令牌可续，
			// 故不设空闲回收。
		},
		Capabilities: meta.Capabilities{
			Control: []string{
				"models.list", "config.schema", "config.get", "config.set",
				"auth.methods", "auth.begin", "auth.status", "auth.finish", "auth.cancel",
				"accounts.list", "accounts.resource_detail", "accounts.refresh", "accounts.checkin",
				"credits.get", "stats.get", "health.check", "ping",
			},
			Conversation: []string{"chat.generate"},
		},
		Icon:  "loomy",
		Color: "#2f6bff",
		Description: "讯飞 Loomy 渠道：credential_import 从本机客户端导入 session（或手工粘贴），" +
			"OpenAI 兼容 SSE 透传，模型前缀 loomy。",
	}
}

// Daemon 是控制面状态（凭据仓库 + 登录流程目录 + 统计）。
type Daemon struct {
	dataDir string
	store   *loomy.Store
	login   *loomy.LoginManager
	stat    *stat.Store
}

// NewDaemon 创建控制面（dataDir 由 core 通过 --data 注入）。
func NewDaemon(dataDir string) *Daemon {
	st := loomy.NewStore(dataDir)
	c := loomy.NewClient(loomy.Config{})
	lm := loomy.NewLoginManager(dataDir, st, c)
	lm.SetLogger(func(format string, a ...any) {
		if Log != nil {
			Log.Infof(format, a...)
		}
	})
	return &Daemon{
		dataDir: dataDir,
		store:   st,
		login:   lm,
		stat:    stat.OpenFor(dataDir, PluginID),
	}
}

// Serve 运行插件（唯一形态 call，W3-65）。
func Serve(ctx context.Context, dataDir string, in io.Reader, out io.Writer) error {
	// 包级日志出口：loomy 包内部的档位/签到诊断走插件日志器。
	loomy.Logf = func(format string, a ...any) {
		if Log != nil {
			Log.Infof(format, a...)
		}
	}
	r := registry(NewDaemon(dataDir))
	// W3-59：请求/响应落盘（WW3_TRACE=1 时生效），联调复盘看「core 发了什么 / 我们回了什么」。
	r.SetTrace(cli.Trace(dataDir, PluginID))
	_ = plugin.ModeCall // 唯一形态（W3-65）：conversation/control 都只走 call
	return r.ServeOnce(ctx, in, out)
}

// registry 组装完整方法表（控制面 + 会话面）。
func registry(d *Daemon) *plugin.Registry {
	r := plugin.New()
	r.Lifecycle(Manifest())

	r.Handle("config.schema", func(_ context.Context, _ Raw) (Raw, *Err) {
		return mustJSON(configSchema()), nil
	})
	r.Handle("config.get", func(_ context.Context, p Raw) (Raw, *Err) {
		cfg := d.loadConfig()
		if in := parseConfig(p); hasConfig(in) {
			cfg = mergeOne(cfg, in)
		}
		return mustJSON(map[string]any{"config": cfg}), nil
	})
	r.Handle("config.set", func(_ context.Context, p Raw) (Raw, *Err) {
		in := parseConfig(p)
		cfg := mergeOne(d.loadConfig(), in)
		if err := d.saveConfig(cfg); err != nil {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "保存配置失败: %v", err)
		}
		// 支持「config.set 带 session」的便捷路径：把 session 直接落成凭据。
		if s := strings.TrimSpace(in.Session); s != "" {
			if _, err := d.adoptSession(context.Background(), cfg, s, ""); err != nil {
				return nil, errf(errkind.Auth, errkind.ScopeAccount, "凭据校验失败: %v", err)
			}
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("auth.methods", func(_ context.Context, p Raw) (Raw, *Err) {
		return mustJSON(d.authMethods(p)), nil
	})
	r.Handle("auth.begin", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.authBegin(ctx, p)
	})
	r.Handle("auth.status", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.authStatus(p)
	})
	r.Handle("auth.finish", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.authFinish(ctx, p)
	})
	r.Handle("auth.cancel", func(_ context.Context, p Raw) (Raw, *Err) {
		var req authflow.CancelRequest
		_ = json.Unmarshal(p, &req)
		if req.FlowID == "" {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 flow_id")
		}
		if err := d.login.Cancel(req.FlowID); err != nil {
			return nil, errf(errkind.NotFound, errkind.ScopeAccount, "登录流程不存在: %v", err)
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("accounts.list", func(_ context.Context, _ Raw) (Raw, *Err) {
		return d.accountsList()
	})
	r.Handle("accounts.resource_detail", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.resourceDetail(ctx, p)
	})
	r.Handle("accounts.refresh", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.accountRefresh(ctx, p)
	})
	r.Handle("accounts.checkin", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.accountCheckin(ctx, p)
	})
	r.Handle("models.list", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.modelsList(ctx, p)
	})
	r.Handle("credits.get", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.creditsGet(ctx, p)
	})
	r.Handle("stats.get", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.statsGet(p)
	})
	r.HandleStream("chat.generate", d.generate)
	return r
}

// ---------- 配置 ----------

func (d *Daemon) configPath() string {
	if d.dataDir == "" {
		return ""
	}
	return filepath.Join(d.dataDir, "config.json")
}

func (d *Daemon) loadConfig() loomy.Config {
	p := d.configPath()
	if p == "" {
		return loomy.Config{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return loomy.Config{}
	}
	var cfg loomy.Config
	_ = json.Unmarshal(b, &cfg)
	return cfg
}

func (d *Daemon) saveConfig(cfg loomy.Config) error {
	p := d.configPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// hasConfig 判断 core 下发的配置是否含任何有效字段。
func hasConfig(c loomy.Config) bool {
	return c.Region != "" || c.Proxy != "" || c.Timeout != 0 || c.BaseURL != "" || c.Auth != "" || c.Session != ""
}

func mergeOne(base, in loomy.Config) loomy.Config {
	if in.Region != "" {
		base.Region = in.Region
	}
	if in.Proxy != "" {
		base.Proxy = in.Proxy
	}
	if in.Timeout != 0 {
		base.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		base.BaseURL = in.BaseURL
	}
	if in.Auth != "" {
		base.Auth = in.Auth
	}
	// Session 只用于「一次性导入」，**绝不落盘到 config.json**：
	// 它是明文凭据，落盘位置必须是 auths/ 下的 0600 凭据文件（见 adoptSession）。
	return base
}

// parseConfig 解析 core 下发的渠道配置。
func parseConfig(p Raw) loomy.Config {
	var w struct {
		Config loomy.Config `json:"config"`
	}
	if err := json.Unmarshal(p, &w); err == nil && hasConfig(w.Config) {
		return w.Config
	}
	var direct loomy.Config
	_ = json.Unmarshal(p, &direct)
	return direct
}

// channelConfig 解析 chat.generate 参数里的 channel_config 字段。
func channelConfig(raw Raw) loomy.Config {
	var w struct {
		ChannelConfig json.RawMessage `json:"channel_config"`
	}
	_ = json.Unmarshal(raw, &w)
	if len(w.ChannelConfig) == 0 {
		return loomy.Config{}
	}
	return loomy.ParseConfig(w.ChannelConfig)
}

// mergeConfig 用请求内嵌的渠道配置覆盖外层配置（非空字段优先）。
func mergeConfig(cfg loomy.Config, req chat.GenerateRequest) loomy.Config {
	in := loomy.ParseConfig(req.ChannelConfig)
	if in.Region != "" {
		cfg.Region = in.Region
	}
	if in.Proxy != "" {
		cfg.Proxy = in.Proxy
	}
	if in.Timeout != 0 {
		cfg.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		cfg.BaseURL = in.BaseURL
	}
	if in.Auth != "" {
		cfg.Auth = in.Auth
	}
	return cfg
}

// uidOf 解析 params 里的账号选择。
func uidOf(p Raw) string {
	var w struct {
		UID string `json:"uid"`
	}
	_ = json.Unmarshal(p, &w)
	return w.UID
}

func configSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"region": map[string]any{
				"type":        "string",
				"title":       "区域",
				"description": "渠道区域（当前仅 loomy）",
				"default":     loomy.DefaultRegion,
			},
			"proxy": map[string]any{
				"type":        "string",
				"title":       "代理",
				"description": "HTTP(S) 代理，例如 http://127.0.0.1:7890",
			},
			"timeout": map[string]any{
				"type":        "integer",
				"title":       "超时（秒）",
				"default":     300,
				"description": "非流式上游请求超时（秒）；流式请求只受空闲超时约束",
			},
			"base_url": map[string]any{
				"type":        "string",
				"title":       "上游基址",
				"default":     loomy.GatewayBase,
				"description": "高级：覆盖上游基址（联调/自建反代用）",
			},
			"auth": map[string]any{
				"type":        "string",
				"title":       "指定凭据",
				"description": "指定使用某个凭据文件名（多账号时用）",
			},
			"session": map[string]any{
				"type":        "string",
				"format":      "password",
				"title":       "Loomy session",
				"description": "手工粘贴的会话凭据（客户端 auth-session.json 的 session 字段）；保存时会校验并落成凭据文件",
			},
		},
	}
}

// ---------- 登录 ----------

// authMethods 只提供凭据导入两条路（不做手机验证码登录，见 loomy/login.go 的说明）。
func (d *Daemon) authMethods(p Raw) authflow.MethodsResult {
	cfg := parseConfig(p)
	region := cfg.Region
	if region == "" {
		region = loomy.DefaultRegion
	}
	return authflow.MethodsResult{
		Region: region,
		Methods: []authflow.Method{
			{
				ID:    loomy.MethodImport,
				Type:  authflow.TypeCredentialImport,
				Label: "从本机客户端导入",
				Description: "读取本机 Loomy 官方客户端已登录的 auth-session.json（零上游请求，" +
					"再发一次 GET /api/v1/models 验活）。",
				Region:  region,
				Default: true,
			},
			{
				ID:          loomy.MethodPaste,
				Type:        authflow.TypeForm,
				Label:       "手工粘贴 session",
				Description: "粘贴客户端 auth-session.json 里的 session 字段（客户端未安装/换机器/已退出时用）。",
				Fields: map[string]any{
					"session": map[string]any{
						"type": "string", "title": "session", "format": "password", "required": true,
					},
					"uid": map[string]any{
						"type": "string", "title": "账号标识（可选）", "required": false,
					},
				},
				Region: region,
			},
		},
		Note: "Loomy 上游无 refresh 端点：session 约 14 天有效，到期需重新导入。" +
			"本插件不做手机验证码登录（旧版 login_loomy 的讯飞 CAccount 签名链路未移植）。",
	}
}

func (d *Daemon) authBegin(ctx context.Context, p Raw) (Raw, *Err) {
	var req authflow.BeginRequest
	_ = json.Unmarshal(p, &req)
	if req.Method == "" {
		req.Method = loomy.MethodImport
	}
	if req.Values == nil {
		req.Values = map[string]string{}
	}
	// 验活要用请求级配置（base_url/proxy/timeout），不能用构造时的默认客户端。
	d.login.SetClient(d.client(parseConfig(p)))
	f, err := d.login.Begin(ctx, req)
	if err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "发起登录失败: %v", err)
	}
	res := authflow.BeginResult{
		FlowID:    f.ID,
		Method:    req.Method,
		State:     f.State,
		Prompt:    f.Hint,
		ExpiresAt: time.Now().Add(loomy.LoginTimeout).Format(time.RFC3339),
		// 本渠道没有回调地址可粘贴（不是 loopback 流程）。
		CanPasteCallback: false,
	}
	if req.Method == loomy.MethodPaste {
		res.Type = authflow.TypeForm
		res.NextPollMS = 0 // form 方式靠 auth.finish 推进，不需要轮询
	} else {
		res.Type = authflow.TypeCredentialImport
		res.NextPollMS = 0 // import 方式同步完成
	}
	if authflow.State(f.State).Terminal() {
		res.NextPollMS = 0
	}
	return mustJSON(res), nil
}

// authStatus 总是返回 StatusResult（错误以 Error 字段承载，Go error 为 nil）。
func (d *Daemon) authStatus(p Raw) (Raw, *Err) {
	var req authflow.StatusRequest
	_ = json.Unmarshal(p, &req)
	if req.FlowID == "" {
		return mustJSON(authflow.StatusResult{
			State: authflow.StateFailed,
			Hint:  "缺少 flow_id",
			Error: &authflow.Error{Kind: string(errkind.BadParams), Message: "缺少 flow_id"},
		}), nil
	}
	f := d.login.Status(req.FlowID)
	res := authflow.StatusResult{
		State: authflow.State(f.State),
		Hint:  f.Hint,
	}
	if authflow.State(f.State).Terminal() {
		res.NextPollMS = 0
	}
	if f.State == string(authflow.StateSuccess) {
		res.Account = d.login.Account(f)
	}
	if f.ErrorKind != "" {
		res.Error = &authflow.Error{Kind: f.ErrorKind, Message: f.ErrorMsg}
	}
	return mustJSON(res), nil
}

func (d *Daemon) authFinish(ctx context.Context, p Raw) (Raw, *Err) {
	var req authflow.FinishRequest
	if err := json.Unmarshal(p, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "请求体解析失败: %v", err)
	}
	if req.FlowID == "" {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 flow_id")
	}
	d.login.SetClient(d.client(parseConfig(p)))
	f, err := d.login.Finish(ctx, req)
	if err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeAccount, "提交凭据失败: %v", err)
	}
	res := authflow.StatusResult{State: authflow.State(f.State), Hint: f.Hint}
	if f.State == string(authflow.StateSuccess) {
		res.Account = d.login.Account(f)
	}
	if f.ErrorKind != "" {
		res.Error = &authflow.Error{Kind: f.ErrorKind, Message: f.ErrorMsg}
	}
	return mustJSON(res), nil
}

// adoptSession 校验并落盘一把 session（config.set 的 session 便捷路径）。
func (d *Daemon) adoptSession(ctx context.Context, cfg loomy.Config, session, uid string) (string, error) {
	a := &loomy.Auth{
		AccessToken: strings.TrimSpace(session),
		ExpiresAt:   time.Now().Unix() + loomy.SessionTTLSeconds,
		Domain:      loomy.APIPrefix,
		UID:         strings.TrimSpace(uid),
		Region:      loomy.DefaultRegion,
	}
	if a.UID == "" {
		a.UID = loomy.DeriveUID(a.AccessToken)
	}
	if a.Nickname == "" {
		a.Nickname = a.UID
	}
	if _, err := d.client(cfg).FetchModels(ctx, a); err != nil {
		e := loomy.AsError(err, errkind.Auth)
		return "", fmt.Errorf("%s", e.Msg)
	}
	return d.store.Save(a)
}

// ---------- 账号 ----------

func (d *Daemon) accountsList() (Raw, *Err) {
	list, _ := d.store.List()
	out := make([]meta.AccountInfo, 0, len(list))
	for _, a := range list {
		uid := a.UID
		if uid == "" {
			uid = a.AuthFile
		}
		status := "ok"
		if a.Expired() {
			status = "expired"
		}
		out = append(out, meta.AccountInfo{
			UID:       uid,
			Nickname:  a.Nickname,
			Status:    status,
			LoginKind: string(authflow.TypeCredentialImport),
			ExpiresAt: a.ExpiresAtText(),
			ChannelID: PluginID,
			Region:    a.RegionOf(),
			Prefixes:  []string{loomy.AuthPrefix},
			AuthFile:  a.AuthFile,
		})
	}
	return mustJSON(map[string]any{"accounts": out}), nil
}

func (d *Daemon) resourceDetail(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, uidOf(p))
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}
	_, items, err := d.client(cfg).UserResourceDetail(ctx, a)
	if err != nil {
		e := loomy.AsError(err, errkind.Server)
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "获取资源失败: %s", e.Msg)
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	// 契约：额度明细返回**裸数组**，前端直接 map 渲染；余额由 accounts.list / credits.get 承载。
	return mustJSON(items), nil
}

// accountRefresh 无实际操作：上游没有 refresh 端点，session 到期只能重新导入。
//
// 返回账号事实（而不是报错），让面板的「刷新」按钮表现得像一次刷新：
// 顺便读一次余额，把最新可用额度带回去。
func (d *Daemon) accountRefresh(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.pickAuth(cfg, uidOf(p))
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}
	msg := "Loomy 上游无 refresh 端点，凭据未变更（session 约 14 天有效，到期请重新导入）"
	if a.Expired() {
		msg = "凭据本地推算已过期（Loomy 无 refresh 端点）；以本次余额读取结果为准，失败则请重新导入"
	}
	var balance *int64
	if bal, _, err := d.client(cfg).UserResourceDetail(ctx, a); err == nil {
		balance = &bal
		msg = fmt.Sprintf("%s；当前可用 %d 积分", msg, bal)
	} else if e := loomy.AsError(err, errkind.Server); e.Kind == errkind.SessionDead {
		// 上游权威结论：session 真失效（HTTP 200 + code 100002），只能重新导入。
		return mustJSON(map[string]any{
			"ok":         false,
			"message":    "session 已失效（Loomy 无 refresh 端点），请重新从本机客户端导入或粘贴新 session",
			"uid":        a.UID,
			"auth_file":  a.AuthFile,
			"expires_at": a.ExpiresAtText(),
			"balance":    balance,
			"refreshed":  false,
		}), nil
	}
	return mustJSON(map[string]any{
		"ok":         balance != nil,
		"message":    msg,
		"uid":        a.UID,
		"auth_file":  a.AuthFile,
		"expires_at": a.ExpiresAtText(),
		"balance":    balance,
		"refreshed":  false,
	}), nil
}

// accountCheckin 单账号 + 批次两级签到（照 raccoon 的 accountCheckin 形状）。
//
// 注意本渠道的签到语义：Loomy 没有独立签到端点，"签到"= 领宠物每日打工奖励
// （0~1000 分，上游按该账号有效对话轮次判档）。因此「未达档位」是常态而非故障，
// 这里按「本轮没有可领」计入成功侧（不拉高失败计数），只有真正的错误才算失败。
func (d *Daemon) accountCheckin(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	uid := uidOf(p)
	list, _ := d.store.List()
	var targets []*loomy.Auth
	for _, a := range list {
		if uid != "" && a.AuthFile != uid && a.UID != uid {
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return nil, errf(errkind.Auth, errkind.ScopeAccount,
			"该渠道尚未导入凭据，请先在面板「从本机客户端导入」或粘贴 session")
	}
	var msgs []string
	failed := 0
	claimed := 0
	var amount int64
	// worst 记录失败侧最有信息量的分类：全失败时按它上报，
	// 让面板能区分「session 失效（要重新导入）」与「上游临时故障（可重试）」。
	worst := errkind.Client
	for _, a := range targets {
		if a.Expired() && Log != nil {
			Log.Infof("loomy checkin uid=%s 本地推算已过期，仍尝试上游请求", a.UID)
		}
		c := d.client(cfg)
		res, err := c.DailyCheckin(ctx, a)
		if res != nil {
			if res.Claimed {
				claimed++
				amount += res.Amount
			}
			if res.Msg != "" {
				msgs = append(msgs, res.Msg)
			}
		}
		if err != nil {
			failed++
			if k := loomy.AsError(err, errkind.Client).Kind; k != "" && k != errkind.Client {
				worst = k
			}
			if res == nil || res.Msg == "" {
				msgs = append(msgs, err.Error())
			}
			if Log != nil {
				Log.Errorf("loomy checkin uid=%s failed: %v", a.UID, err)
			}
		}
	}
	if failed == len(targets) {
		return nil, errf(worst, scopeOfKind(worst), "签到失败: %s", strings.Join(msgs, "; "))
	}
	return mustJSON(map[string]any{
		"ok":      true,
		"claimed": claimed,
		"amount":  amount,
		"total":   len(targets),
		"message": strings.Join(msgs, "; "),
	}), nil
}

// ---------- 模型 / 积分 / 统计 ----------

func (d *Daemon) modelsList(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, "")
	if aerr != nil {
		return mustJSON(map[string]any{"models": prefixModels(loomy.StaticModels())}), nil
	}
	ms, err := d.client(cfg).FetchModels(ctx, a)
	if err != nil || len(ms) == 0 {
		if Log != nil && err != nil {
			Log.Errorf("拉取模型目录失败，回落静态表: %v", err)
		}
		ms = loomy.StaticModels()
	}
	return mustJSON(map[string]any{"models": prefixModels(ms)}), nil
}

func prefixModels(ms []meta.ModelInfo) []meta.ModelInfo {
	out := make([]meta.ModelInfo, 0, len(ms))
	for _, m := range ms {
		m.ID = loomy.PrefixModel(m.ID)
		out = append(out, m)
	}
	return out
}

func (d *Daemon) creditsGet(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, uidOf(p))
	if aerr != nil {
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}}), nil
	}
	balance, items, err := d.client(cfg).UserResourceDetail(ctx, a)
	if err != nil {
		if Log != nil {
			Log.Errorf("读取积分失败: %v", err)
		}
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}}), nil
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	return mustJSON(map[string]any{"balance": balance, "items": items, "unit": "credits"}), nil
}

func (d *Daemon) statsGet(p Raw) (Raw, *Err) {
	var q struct {
		Days int `json:"days"`
	}
	_ = json.Unmarshal(p, &q)
	days := q.Days
	if days <= 0 {
		days = 7
	}
	if d.stat == nil {
		return mustJSON(stat.Summary{Days: []stat.Day{}}), nil
	}
	return mustJSON(stat.Summarize(d.stat.Query(days))), nil
}

// ---------- 账号解析与统计写入 ----------

// account 选取可用账号。
//
// 与 raccoon 的差别：**没有 refresh 续期分支** —— 上游无 refresh 端点。
// 也**不因为本地推算过期就拒绝**：`expiresAt` 是「客户端文件 updatedAt + 14 天」算出来的
// （上游响应不带到期时间），实测会早于真实失效点。硬拦会把还能用的账号锁死，
// 故只记一条日志并照常请求，由上游的 `HTTP 200 + code 100002` 给出权威结论。
func (d *Daemon) account(_ context.Context, cfg loomy.Config, uid string) (*loomy.Auth, *loomy.Error) {
	a, aerr := d.pickAuth(cfg, uid)
	if aerr != nil {
		return nil, aerr
	}
	if a.Expired() && Log != nil {
		Log.Infof("loomy uid=%s 本地推算已过期（expires_at=%s），仍尝试上游请求",
			a.UID, a.ExpiresAtText())
	}
	return a, nil
}

// pickAuth 按 uid / cfg.Auth / 列表顺序选取凭据。
func (d *Daemon) pickAuth(cfg loomy.Config, uid string) (*loomy.Auth, *loomy.Error) {
	if uid == "" {
		uid = cfg.Auth
	}
	if uid != "" {
		if a, err := d.store.Load(uid); err == nil {
			return a, nil
		}
		if a, err := d.store.FindByUID(uid); err == nil {
			return a, nil
		}
		return nil, &loomy.Error{Kind: errkind.Auth, Msg: fmt.Sprintf("未找到账号 %s，请先导入凭据", uid)}
	}
	list, _ := d.store.List()
	var pick *loomy.Auth
	for _, a := range list {
		if !a.Expired() {
			pick = a
			break
		}
	}
	if pick == nil && len(list) > 0 {
		pick = list[0]
	}
	if pick == nil {
		return nil, &loomy.Error{Kind: errkind.Auth, Msg: "该渠道尚未导入凭据，请先在面板完成导入"}
	}
	return pick, nil
}

// client 构造按配置定制的上游客户端。
func (d *Daemon) client(cfg loomy.Config) *loomy.Client {
	return loomy.NewClient(cfg)
}

// statRecord 是待写入统计的一条记录（会话面内部结构）。
type statRecord struct {
	Kind               string
	OK                 bool
	Model              string
	Account            string
	Region             string
	ErrKind            string
	PromptTokens       int
	CompletionTokens   int
	TotalTokens        int
	CachedTokens       int
	CachedReported     bool
	PromptReported     bool
	CompletionReported bool
	TotalReported      bool
	FirstTokenMs       int
	Time               time.Duration
}

// appendStat 把内部记录写入 stat.Store（fail-open；未上报 token 记 -1）。
func (d *Daemon) appendStat(rec statRecord) {
	if d.stat == nil {
		return
	}
	p, cp, t := rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens
	if p == 0 && cp == 0 && t == 0 {
		p, cp, t = -1, -1, -1
	}
	d.stat.Append(stat.Record{
		Kind:               rec.Kind,
		Channel:            PluginID,
		Account:            rec.Account,
		Region:             rec.Region,
		Model:              rec.Model,
		ErrKind:            rec.ErrKind,
		OK:                 rec.OK,
		PromptTokens:       p,
		CompletionTokens:   cp,
		TotalTokens:        t,
		CachedTokens:       rec.CachedTokens,
		CachedReported:     rec.CachedReported,
		PromptReported:     rec.PromptReported,
		CompletionReported: rec.CompletionReported,
		TotalReported:      rec.TotalReported,
		TimeMs:             int(rec.Time.Milliseconds()),
		FirstTokenMs:       rec.FirstTokenMs,
	})
}
