// webapp_login.go —— 飞牛影视直连登录与极简凭据管理（无统一网关、无 OAuth 授权跳转）。
//
// 凭据只留在当前浏览器：
//   1. 账号密码登录或快捷授权成功后，只下发 30 天 HttpOnly Cookie（anibox-fn-token），不写入 config.json；
//   2. 后续请求只认这份 Cookie。没有 Cookie 就要求本浏览器重新登录，不借用 NAS 上别的设备留下的凭据；
//   3. 旧版落盘的 webapp_fn_token / webapp_fn_token:* 在探测、登录、退出时清掉，避免局域网其他设备被自动带上登录；
//   4. 退出只使当前浏览器的 Cookie 失效，不影响其他浏览器各自的登录。
package bridge

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"fntvplus/internal/gateway"
)

const (
	loginCooldownSecs   = 30
	fnTokenSettingKey   = "webapp_fn_token"
	fnTokenCookieMaxAge = 30 * 24 * 3600
	// 不用 Trim-MC-token 这个名字：飞牛 v1 login 不发这个 Cookie，反代也会把它吃掉；
	// 浏览器只留这份本应用 Cookie，Go 桥再把它转成上游 Authorization。
	aniboxFnCookie = "anibox-fn-token"
)

// purgeStoredFnTokens 删除旧版写在 NAS 上的飞牛 token（含按用户隔离的前缀键）。
// 登录不再落盘；残留键只在探测、登录、退出时清掉。
func (b *Bridge) purgeStoredFnTokens() {
	if b == nil || b.cfg == nil {
		return
	}
	_ = b.cfg.DeleteSetting(fnTokenSettingKey)
	_ = b.cfg.DeleteSettingsByPrefix(fnTokenSettingKey + ":")
}

// TokenForRequest 返回当前浏览器的飞牛 token。
// 优先读请求头（localStorage 回传），再读 Cookie。两者都只存在于发起请求的这台浏览器。
func (b *Bridge) TokenForRequest(r *http.Request) string {
	return requestFnToken(r, "")
}

// requestFnToken 合并请求头、调用方显式传入和 Cookie 三路凭据。
func requestFnToken(r *http.Request, bodyToken string) string {
	if r != nil {
		if t := strings.TrimSpace(r.Header.Get("X-Anibox-Fn-Token")); t != "" && t != "-" {
			return t
		}
	}
	if t := strings.TrimSpace(bodyToken); t != "" {
		return t
	}
	if r == nil {
		return ""
	}
	if t := extractCookieToken(r.Header.Get("Cookie")); t != "" {
		return t
	}
	if t := strings.TrimSpace(r.Header.Get("Authorization")); t != "" && !strings.EqualFold(t, "Bearer") {
		t = strings.TrimSpace(strings.TrimPrefix(t, "Bearer "))
		if t != "" && t != "-" {
			return t
		}
	}
	return ""
}

func jsonCode(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}

// findLoginToken 从飞牛登录响应里取出 token，并把它从回包中删掉。
func findLoginToken(v any) string {
	obj, ok := v.(map[string]any)
	if !ok {
		if s, ok := v.(string); ok && strings.HasPrefix(strings.TrimSpace(s), "{") {
			var inner any
			if json.Unmarshal([]byte(s), &inner) == nil {
				return findLoginToken(inner)
			}
		}
		return ""
	}
	for _, k := range []string{"token", "access_token", "accessToken"} {
		if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
			delete(obj, k)
			return strings.TrimSpace(s)
		}
	}
	for _, nest := range []string{"data", "user", "account"} {
		if raw, ok := obj[nest].(string); ok && nest == "data" && strings.HasPrefix(strings.TrimSpace(raw), "{") {
			var inner any
			if json.Unmarshal([]byte(raw), &inner) == nil {
				if tok := findLoginToken(inner); tok != "" {
					obj[nest] = inner
					return tok
				}
			}
			continue
		}
		if m, ok := obj[nest].(map[string]any); ok {
			if tok := findLoginToken(m); tok != "" {
				return tok
			}
		}
	}
	return ""
}

// setFnTokenCookie 向当前浏览器写入或清除 anibox-fn-token。
// 直接写 Set-Cookie，避免 net/http 因 token 含 '=' 把 Cookie 整段丢掉。
func setFnTokenCookie(w http.ResponseWriter, r *http.Request, tok string) {
	if w == nil {
		return
	}
	secure := ""
	if requestScheme(r) == "https" {
		secure = "; Secure"
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		w.Header().Set("X-Anibox-Fn-Token", "-")
		w.Header().Add("Set-Cookie", aniboxFnCookie+"=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"+secure)
		w.Header().Add("Set-Cookie", "Trim-MC-token=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"+secure)
		return
	}
	w.Header().Set("X-Anibox-Fn-Token", tok)
	if len(tok) <= 3500 {
		w.Header().Add("Set-Cookie", fmt.Sprintf("%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax%s", aniboxFnCookie, url.QueryEscape(tok), fnTokenCookieMaxAge, secure))
	}
}

// saveFnTokenFor 把有效的 Trim-MC-token 只写给当前浏览器，并清掉 NAS 上的旧副本。
func (b *Bridge) saveFnTokenFor(w http.ResponseWriter, r *http.Request, tok string) {
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return
	}
	b.purgeStoredFnTokens()
	setFnTokenCookie(w, r, tok)
}

// clearFnTokenFor 使当前浏览器的飞牛 Cookie 失效，并清掉 NAS 上的旧 token。
func (b *Bridge) clearFnTokenFor(w http.ResponseWriter, r *http.Request) {
	b.purgeStoredFnTokens()
	setFnTokenCookie(w, r, "")
}

// stripFnSessionCookie 从 Cookie 头中剥离登录凭据，仅保留其余辅助 Cookie（如访问码）。
func stripFnSessionCookie(cookieHeader string) string {
	if strings.TrimSpace(cookieHeader) == "" {
		return ""
	}
	var kept []string
	for _, part := range strings.Split(cookieHeader, ";") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, "=", 2)
		name := ""
		if len(kv) >= 1 {
			name = strings.TrimSpace(kv[0])
		}
		if strings.EqualFold(name, "Trim-MC-token") || strings.EqualFold(name, aniboxFnCookie) {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, "; ")
}

// buildFnOSCallWithToken 使用指定 token 与当前请求上下文构造上游飞牛调用凭据。
func buildFnOSCallWithToken(r *http.Request, tok string) fnOSCall {
	tok = strings.TrimSpace(tok)
	cleanCookie, host := "", ""
	if r != nil {
		cleanCookie = stripFnSessionCookie(r.Header.Get("Cookie"))
		host = stripHostPort(r.Host)
	}
	return fnOSCall{
		Cookie:        mergeCookie(cleanCookie, "mode=relay; Trim-MC-token="+tok),
		Host:          host,
		Authorization: tok,
	}
}

// authedFnOSCall 返回当前请求浏览器 Cookie 对应的飞牛影视调用凭据。
func (b *Bridge) authedFnOSCall(r *http.Request) (fnOSCall, bool) {
	tok := b.TokenForRequest(r)
	if tok == "" {
		return fnOSCall{}, false
	}
	return buildFnOSCallWithToken(r, tok), true
}

// extractCookieToken 从浏览器请求的 Cookie 头中提取 anibox-fn-token。
func extractCookieToken(cookieHeader string) string {
	for _, part := range strings.Split(cookieHeader, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), aniboxFnCookie) {
			val := strings.TrimSpace(kv[1])
			if unesc, err := url.QueryUnescape(val); err == nil && unesc != "" {
				return unesc
			}
			return val
		}
	}
	return ""
}

// stripHostPort 去掉 Host 中的端口号（如 NAS:22350 -> NAS），避免回环请求上游飞牛时端口不匹配。
func stripHostPort(hostPort string) string {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(hostPort); err == nil {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return hostPort
}

// requestScheme 推导浏览器实际访问协议（兼容 HTTPS 反向代理与本地 HTTP 端口）。
func requestScheme(r *http.Request) string {
	if r == nil {
		return "http"
	}
	if p := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); p != "" {
		first := strings.ToLower(strings.TrimSpace(strings.SplitN(p, ",", 2)[0]))
		if first == "https" || first == "http" {
			return first
		}
	}
	if p := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Scheme"))); p == "https" || p == "http" {
		return p
	}
	if fwd := strings.ToLower(r.Header.Get("Forwarded")); strings.Contains(fwd, "proto=https") {
		return "https"
	}
	if r.TLS != nil {
		return "https"
	}
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
		if u, err := url.Parse(orig); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
			return u.Scheme
		}
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		if u, err := url.Parse(ref); err == nil && (u.Scheme == "https" || u.Scheme == "http") {
			return u.Scheme
		}
	}
	return "http"
}

type loginFailEntry struct {
	until time.Time
	fp    string // 密码指纹（md5hex）：改密码立即放行
}

var (
	loginFailMu    sync.Mutex
	loginFailUntil = map[string]loginFailEntry{}
)

// handleWebappLogout POST 退出当前浏览器的飞牛影视登录态（只清本浏览器 Cookie）。
func (b *Bridge) handleWebappLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	u := gateway.FromContext(r.Context())
	b.clearFnTokenFor(w, r)
	log.Printf("[webapp-login] 已退出飞牛影视账号")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "gateway": u})
}

// handleWebappLogin POST {username, password} 直连飞牛影视 /v/api/v1/login 登录并保存 token。
func (b *Bridge) handleWebappLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(raw, &body) != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	username := strings.TrimSpace(body.Username)
	if username == "" || body.Password == "" {
		writeErr(w, http.StatusBadRequest, "请填写账号与密码")
		return
	}

	// 节流闸门（防同一错误密码连点触发飞牛临时封禁）
	fp := md5hex(body.Password)
	key := b.effectiveUpstream() + "|" + username
	loginFailMu.Lock()
	if e, ok := loginFailUntil[key]; ok && time.Now().Before(e.until) {
		wait := int(time.Until(e.until).Seconds() + 0.9)
		loginFailMu.Unlock()
		if e.fp == fp {
			writeErr(w, http.StatusTooManyRequests, "刚才用同一份密码登录失败过，请先核对密码再试；为避免触发飞牛账号临时封禁，请等待 "+itoa(wait)+" 秒后再试。")
			return
		}
		loginFailMu.Lock()
		delete(loginFailUntil, key)
		loginFailMu.Unlock()
	} else {
		loginFailMu.Unlock()
	}

	payload, _ := json.Marshal(map[string]any{
		"app_name": "trimemedia-web",
		"username": username,
		"password": body.Password,
	})
	hdr := make(http.Header)
	if authx := genAuthx("/v/api/v1/login", string(payload)); authx != "" {
		hdr.Set("Authx", authx)
	}
	hdr.Set("Content-Type", "application/json")
	hdr.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) anibox")

	resp, err := b.doFnOSRequest(r.Context(), b.fnClient, http.MethodPost, b.effectiveUpstream()+"/v/api/v1/login", payload, hdr, stripHostPort(r.Host))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "无法连接飞牛影视服务："+err.Error())
		return
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	if out == nil {
		out = map[string]any{}
	}

	isHTTPS := requestScheme(r) == "https"
	// 先透传上游返回的非 token 辅助 Cookie，再由 saveFnTokenFor 统一落规范的 Trim-MC-token Cookie
	for _, sc := range resp.Cookies() {
		if strings.EqualFold(sc.Name, "Trim-MC-token") {
			continue
		}
		sc.Secure = isHTTPS
		sc.Domain = ""
		http.SetCookie(w, sc)
	}

	code, hasCode := jsonCode(out["code"])
	if hasCode && code != 0 {
		loginFailMu.Lock()
		loginFailUntil[key] = loginFailEntry{until: time.Now().Add(loginCooldownSecs * time.Second), fp: fp}
		loginFailMu.Unlock()
	} else {
		if hasCode && code == 0 {
			loginFailMu.Lock()
			delete(loginFailUntil, key)
			loginFailMu.Unlock()
		}
		tok := findLoginToken(out)
		if tok == "" {
			for _, sc := range resp.Cookies() {
				if strings.EqualFold(sc.Name, "Trim-MC-token") && strings.TrimSpace(sc.Value) != "" {
					tok = strings.TrimSpace(sc.Value)
					break
				}
			}
		}
		if tok != "" {
			b.saveFnTokenFor(w, r, tok)
			out["fnToken"] = tok
			if cleaned, err := json.Marshal(out); err == nil {
				data = cleaned
			}
			log.Printf("[webapp-login] 账号登录成功，token 已交给当前浏览器 (user=%s len=%d)", username, len(tok))
		} else if hasCode && code == 0 {
			keys := make([]string, 0, len(out))
			for k := range out {
				keys = append(keys, k)
			}
			log.Printf("[webapp-login] 登录响应 code=0 但没有 token (user=%s keys=%s)", username, strings.Join(keys, ","))
			out["code"] = float64(-1)
			out["msg"] = "飞牛已响应，但没有返回登录凭据"
			if cleaned, err := json.Marshal(out); err == nil {
				data = cleaned
			}
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
