package loomy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/wild-work3/ww3-protocol/authflow"
	"github.com/wild-work3/ww3-protocol/errkind"
)

// login.go Loomy 凭据获取（credential_import + 手工粘贴两种方式）。
//
// # 为什么不做手机验证码登录
//
// 旧版 wild-work 的 `dev/internal/login_loomy/`（2489 行）实现了讯飞 CAccount 的
// 手机验证码链路（HMAC-SHA1 签名 + /login/phone/sendMsgCode + /login/phone/checkCode）。
// 本插件不搬这条链路，理由：
//   - 它需要反向签名算法与 account.xfinfr.com 的可用性，任何一处漂移都会让登录整条失效；
//   - 官方桌面客户端已经把 session 落在本机，直接导入**零请求、零签名**；
//   - 本任务书明确允许简化（"若导入逻辑依赖大量本机路径探测，可简化为 form"）。
//
// 于是提供两个方法：
//
//	import  从本机官方客户端读 auth-session.json（默认，零上游请求）
//	paste   手工粘贴 session（兜底：客户端未装/换机器/已退出登录）
//
// 两者最终都产出一把 session（14 天有效，上游无 refresh 端点），
// 并在保存前用 `GET /api/v1/models` 验活一次（单请求）。

const (
	// MethodImport 从本机官方客户端导入凭据。
	MethodImport = "import"
	// MethodPaste 手工粘贴 session。
	MethodPaste = "paste"
	// LoginTimeout 等待用户粘贴的上限。
	LoginTimeout = 10 * time.Minute
)

// localSession 是官方客户端 auth-session.json 的读取结果。
type localSession struct {
	Session   string `json:"session"`
	UserID    string `json:"userid"`
	Phone     string `json:"phone"`
	UpdatedAt int64  `json:"updatedAt"`
	Path      string `json:"-"`
}

// localSessionPaths 枚举官方客户端凭据文件的候选路径。
//
// Windows 主路径用通配 `C:\Users\Public\Loomy\<hash>\userData\auth-session.json`：
// 旧版曾尝试自己算 `sha256(用户名)[:12]` 拼目录，结果跨账户/跨客户端版本全部失配。
// 通配枚举不需要知道 hash 规则，是唯一稳的取法。
func localSessionPaths() []string {
	var out []string
	if pub := os.Getenv("PUBLIC"); pub != "" {
		matches, _ := filepath.Glob(filepath.Join(pub, "Loomy", "*", "userData", "auth-session.json"))
		sort.Strings(matches)
		out = append(out, matches...)
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		out = append(out, filepath.Join(appData, "Loomy", "auth-session.json"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		out = append(out,
			filepath.Join(home, "Library", "Application Support", "loomy", "auth-session.json"),
			filepath.Join(home, ".config", "Loomy", "auth-session.json"),
		)
	}
	return out
}

// ImportLocalSessions 读取本机所有可用的客户端 session（按 updatedAt 倒序）。
//
// 只读文件、不发请求；坏文件/空 session 一律跳过，绝不因一个坏文件中断枚举。
func ImportLocalSessions() []localSession {
	var out []localSession
	for _, p := range localSessionPaths() {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var s localSession
		if err := json.Unmarshal(raw, &s); err != nil {
			continue
		}
		if strings.TrimSpace(s.Session) == "" {
			continue
		}
		s.Path = p
		s.Session = strings.TrimSpace(s.Session)
		s.UpdatedAt = normalizeSec(s.UpdatedAt)
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	return out
}

// sessionExpiry 由客户端文件的 updatedAt 推算 session 到期（上游响应不带到期时间）。
func sessionExpiry(updatedAt int64) int64 {
	base := updatedAt
	if base <= 0 {
		base = time.Now().Unix()
	}
	return base + SessionTTLSeconds
}

// DeriveUID 给"只有 session、没有 uid"的粘贴路径生成稳定且不泄露凭据的账号标识。
//
// 用 sha256(session) 前 12 位十六进制：同一把 session 反复粘贴命中同一个凭据文件
// （不会越粘越多），而文件名反推不出 token。
func DeriveUID(session string) string {
	sum := sha256.Sum256([]byte(session))
	return "s" + hex.EncodeToString(sum[:])[:12]
}

// newFlowID 生成登录流程 ID。
func newFlowID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("f%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// LoginFlow 是落盘的登录流程状态（**严禁写入任何 token**）。
type LoginFlow struct {
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
	Method    string `json:"method"`
	State     string `json:"state"`
	Hint      string `json:"hint,omitempty"`
	ErrorKind string `json:"error_kind,omitempty"`
	ErrorMsg  string `json:"error_msg,omitempty"`
	UID       string `json:"uid,omitempty"`
	Nickname  string `json:"nickname,omitempty"`
	AuthFile  string `json:"auth_file,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

// LoginManager 管理登录流程的落盘（<data>/auths/flows/）与凭据写入。
type LoginManager struct {
	dir    string
	store  *Store
	client *Client
	logf   func(string, ...any)
}

// NewLoginManager 创建登录管理器。
func NewLoginManager(dataDir string, st *Store, c *Client) *LoginManager {
	return &LoginManager{
		dir:    filepath.Join(dataDir, "auths", "flows"),
		store:  st,
		client: c,
		logf:   func(string, ...any) {},
	}
}

// SetLogger 注入日志出口。
func (m *LoginManager) SetLogger(f func(string, ...any)) {
	if f != nil {
		m.logf = f
	}
}

// SetClient 替换上游客户端（每次 auth.begin/auth.finish 按请求内的渠道配置重建）。
//
// 必须按请求重建：base_url/proxy/timeout 是请求级配置，若沿用构造时的默认客户端，
// 验活会打到真实上游（联调/自建反代全部失效）。
func (m *LoginManager) SetClient(c *Client) {
	if c != nil {
		m.client = c
	}
}

// Dir 返回流程文件目录。
func (m *LoginManager) Dir() string { return m.dir }

func (m *LoginManager) save(f *LoginFlow) error {
	return writeJSON(filepath.Join(m.dir, f.ID+".json"), f)
}

func (m *LoginManager) load(id string) (*LoginFlow, error) {
	id = sanitizeName(id)
	if id == "" {
		return nil, os.ErrNotExist
	}
	var f LoginFlow
	if err := readJSON(filepath.Join(m.dir, id+".json"), &f); err != nil {
		return nil, err
	}
	return &f, nil
}

// gc 清理超过 1 天的流程文件（无副作用，失败忽略）。
func (m *LoginManager) gc() {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		p := filepath.Join(m.dir, e.Name())
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 24*time.Hour {
			_ = os.Remove(p)
		}
	}
}

// Begin 发起登录。
//
// import 方式**同步完成**（读本机文件 + 一次验活请求），直接返回 success/failed；
// paste 方式返回 waiting_input，等 auth.finish 提交 session。
func (m *LoginManager) Begin(ctx context.Context, req authflow.BeginRequest) (*LoginFlow, error) {
	m.gc()
	method := req.Method
	if method == "" {
		method = MethodImport
	}
	f := &LoginFlow{
		ID:        newFlowID(),
		CreatedAt: time.Now().Format(time.RFC3339),
		Method:    method,
		State:     string(authflow.StateWaitingUser),
	}
	switch method {
	case MethodImport:
		// 允许通过 values.session 直接给 session（等价 paste，但走 import 的同步语义）。
		if s := strings.TrimSpace(req.Values["session"]); s != "" {
			return m.accept(ctx, f, s, req.Values["uid"], req.Values["nickname"], 0)
		}
		sessions := ImportLocalSessions()
		if len(sessions) == 0 {
			f.State = string(authflow.StateFailed)
			f.Hint = "未在本机找到 Loomy 客户端凭据，请改用「手工粘贴 session」"
			f.ErrorKind = string(errkind.Auth)
			f.ErrorMsg = f.Hint
			_ = m.save(f)
			return f, nil
		}
		pick := sessions[0]
		f.Hint = "已从本机客户端导入（" + pick.Path + "）"
		return m.accept(ctx, f, pick.Session, pick.UserID, pick.Phone, pick.UpdatedAt)
	case MethodPaste:
		f.State = string(authflow.StateWaitingInput)
		f.Hint = "请粘贴 Loomy 客户端的 session（客户端 auth-session.json 的 session 字段）"
		if err := m.save(f); err != nil {
			return nil, err
		}
		return f, nil
	default:
		return nil, fmt.Errorf("不支持的登录方式 %q（可用：%s / %s）", method, MethodImport, MethodPaste)
	}
}

// accept 验活并保存凭据；成功时把流程置为 success 并回填账号事实。
func (m *LoginManager) accept(ctx context.Context, f *LoginFlow, session, uid, nickname string, updatedAt int64) (*LoginFlow, error) {
	session = strings.TrimSpace(session)
	if session == "" {
		f.State = string(authflow.StateFailed)
		f.Hint = "session 为空"
		f.ErrorKind = string(errkind.BadParams)
		f.ErrorMsg = f.Hint
		_ = m.save(f)
		return f, nil
	}
	a := &Auth{
		AccessToken: session,
		ExpiresAt:   sessionExpiry(updatedAt),
		Domain:      APIPrefix,
		UID:         strings.TrimSpace(uid),
		Nickname:    strings.TrimSpace(nickname),
		Region:      DefaultRegion,
	}
	if a.UID == "" {
		a.UID = DeriveUID(session)
	}
	if a.Nickname == "" {
		a.Nickname = a.UID
	}
	// 验活：一次 GET /api/v1/models。401 / 业务码 100002 → SessionDead。
	if _, err := m.client.FetchModels(ctx, a); err != nil {
		e := AsError(err, errkind.Auth)
		f.State = string(authflow.StateFailed)
		f.Hint = "凭据校验失败：" + truncate(e.Msg, 160)
		f.ErrorKind = string(e.Kind)
		f.ErrorMsg = f.Hint
		m.logf("loomy login uid=%s state=failed kind=%s", a.UID, e.Kind)
		_ = m.save(f)
		return f, nil
	}
	name, err := m.store.Save(a)
	if err != nil {
		f.State = string(authflow.StateFailed)
		f.Hint = "保存凭据失败：" + truncate(err.Error(), 160)
		f.ErrorKind = string(errkind.AccountFault)
		f.ErrorMsg = f.Hint
		_ = m.save(f)
		return f, nil
	}
	f.State = string(authflow.StateSuccess)
	f.UID = a.UID
	f.Nickname = a.Nickname
	f.AuthFile = name
	f.ExpiresAt = a.ExpiresAt
	if f.Hint == "" {
		f.Hint = "凭据导入成功"
	}
	m.logf("loomy login uid=%s state=success auth_file=%s", a.UID, name)
	_ = m.save(f)
	return f, nil
}

// Status 读取流程状态（超时自动置 expired）。
func (m *LoginManager) Status(id string) *LoginFlow {
	f, err := m.load(id)
	if err != nil {
		return &LoginFlow{
			ID:        id,
			State:     string(authflow.StateExpired),
			Hint:      "登录流程不存在或已过期，请重新发起",
			ErrorKind: string(errkind.NotFound),
			ErrorMsg:  "登录流程不存在或已过期，请重新发起",
		}
	}
	if created, ok := parseSiteTime(f.CreatedAt); ok &&
		f.State == string(authflow.StateWaitingInput) && time.Since(created) > LoginTimeout {
		f.State = string(authflow.StateExpired)
		f.Hint = "登录超时（10 分钟），请重新发起"
		f.ErrorKind = string(errkind.Auth)
		f.ErrorMsg = f.Hint
	}
	return f
}

// Finish 提交手工粘贴的 session（paste 方式的收尾）。
func (m *LoginManager) Finish(ctx context.Context, req authflow.FinishRequest) (*LoginFlow, error) {
	f := m.Status(req.FlowID)
	if f.ID == "" {
		return nil, fmt.Errorf("缺少 flow_id")
	}
	if authflow.State(f.State).Terminal() && f.State != string(authflow.StateWaitingInput) {
		return f, nil // 已完成/已失败/已取消：原样返回，不重复写凭据
	}
	session := strings.TrimSpace(req.Values["session"])
	if session == "" {
		return f, fmt.Errorf("缺少 session")
	}
	f.Method = MethodPaste
	return m.accept(ctx, f, session, req.Values["uid"], req.Values["nickname"], 0)
}

// Cancel 取消流程（删掉流程文件；已写入的凭据不动）。
func (m *LoginManager) Cancel(id string) error {
	f, err := m.load(id)
	if err != nil {
		return err
	}
	f.State = string(authflow.StateCancelled)
	f.Hint = "登录已取消"
	_ = m.save(f)
	return nil
}

// Account 把成功流程转成 authflow.Account（auth.status 的返回体）。
func (m *LoginManager) Account(f *LoginFlow) *authflow.Account {
	if f == nil || f.State != string(authflow.StateSuccess) {
		return nil
	}
	exp := ""
	if f.ExpiresAt > 0 {
		exp = time.Unix(f.ExpiresAt, 0).Format(time.RFC3339)
	}
	return &authflow.Account{
		UID:       f.UID,
		Nickname:  f.Nickname,
		ChannelID: ChannelName,
		Region:    DefaultRegion,
		ExpiresAt: exp,
		LoginKind: string(authflow.TypeCredentialImport),
		AuthFile:  f.AuthFile,
	}
}
