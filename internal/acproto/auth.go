package acproto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// loginDoc is the subset of AnyConnect config-auth XML we need. ocserv-go
// returns ocserv-style documents (type=auth-request / complete) and
// ASA-style documents (<auth id="success"> inside the login page).
type loginForm struct {
	Action string `xml:"action,attr"`
	Inputs []struct {
		Type string `xml:"type,attr"`
		Name string `xml:"name,attr"`
	} `xml:"input"`
}

type loginAuth struct {
	ID      string     `xml:"id,attr"`
	Message string     `xml:"message"`
	Error   string     `xml:"error"`
	Form    *loginForm `xml:"form"`
}

type loginDoc struct {
	XMLName xml.Name
	Type    string     `xml:"type,attr"`
	Auth    *loginAuth `xml:"auth"`

	// ASA style documents (POST /+webvpn+/index.html) have <auth> as root.
	ID      string     `xml:"id,attr"`
	Message string     `xml:"message"`
	Error   string     `xml:"error"`
	Form    *loginForm `xml:"form"`
}

func parseLoginDoc(body []byte) (*loginDoc, error) {
	var d loginDoc
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	if d.Auth == nil && strings.EqualFold(d.XMLName.Local, "auth") {
		d.Auth = &loginAuth{ID: d.ID, Message: d.Message, Error: d.Error, Form: d.Form}
	}
	return &d, nil
}

func (d *loginDoc) success() bool {
	if d.Auth == nil {
		return d.Type == "complete"
	}
	return d.Auth.ID == "success" || d.Type == "complete"
}

func (d *loginDoc) wants(field string) bool {
	if d.Auth == nil || d.Auth.Form == nil {
		return false
	}
	for _, in := range d.Auth.Form.Inputs {
		if strings.EqualFold(in.Name, field) {
			return true
		}
	}
	return false
}

func (d *loginDoc) message() string {
	if d.Auth == nil {
		return ""
	}
	if s := strings.TrimSpace(d.Auth.Error); s != "" {
		return s
	}
	return strings.TrimSpace(d.Auth.Message)
}

func (d *loginDoc) action() string {
	if d.Auth != nil && d.Auth.Form != nil && d.Auth.Form.Action != "" {
		return d.Auth.Form.Action
	}
	return "/auth"
}

// login walks the webvpn form flow:
//
//	POST /                -> auth-request (username form)
//	POST /auth username   -> auth-request (password form)
//	POST /auth password   -> complete + webvpn cookies
//
// Real AnyConnect clients do exactly this, and ocserv-go accepts the same
// requests from a raw TLS connection. Cookies are tracked manually because the
// CSTP connection is not managed by net/http.
func login(ctx context.Context, conn io.Writer, br *bufio.Reader, cfg *Config, cookies map[string]string) (*loginDoc, error) {
	doc, err := postForm(ctx, conn, br, cfg, cookies, "/", url.Values{})
	if err != nil {
		return nil, err
	}
	sentPass := false
	for step := 0; step < 6; step++ {
		if doc.success() {
			return doc, nil
		}
		if doc.Auth == nil || doc.Auth.Form == nil {
			msg := doc.message()
			if msg == "" {
				msg = "服务器没有返回登录表单"
			}
			return nil, fmt.Errorf("%s", msg)
		}

		vals := url.Values{}
		if doc.wants("username") {
			vals.Set("username", cfg.Username)
		}
		if doc.wants("password") {
			if sentPass {
				return nil, fmt.Errorf("用户名或密码错误")
			}
			vals.Set("password", cfg.Password)
			sentPass = true
		}
		if len(vals) == 0 {
			// Some ASA builds only list generic inputs; send both once.
			vals.Set("username", cfg.Username)
			vals.Set("password", cfg.Password)
			sentPass = true
		}

		action := doc.action()
		if action == "" {
			action = "/auth"
		}
		next, err := postForm(ctx, conn, br, cfg, cookies, action, vals)
		if err != nil {
			return nil, err
		}
		if next.message() != "" && next.Auth != nil && next.Auth.Error != "" {
			return nil, fmt.Errorf("%s", next.message())
		}
		doc = next
	}
	return nil, fmt.Errorf("登录步骤过多，服务器行为异常")
}

func postForm(ctx context.Context, conn io.Writer, br *bufio.Reader, cfg *Config, cookies map[string]string, path string, vals url.Values) (*loginDoc, error) {
	body := []byte(vals.Encode())
	u := &url.URL{Path: path}
	req := &http.Request{
		Method:        http.MethodPost,
		URL:           u,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Host:          cfg.Server,
		Header:        make(http.Header),
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	req.Header.Set("User-Agent", cfg.userAgent())
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Transcend-Version", "1")
	req.Header.Set("X-Aggregate-Auth", "1")
	req.Header.Set("X-Support-HTTP-Auth", "true")
	if c := cookieHeader(cookies); c != "" {
		req.Header.Set("Cookie", c)
	}
	if err := req.Write(conn); err != nil {
		return nil, fmt.Errorf("发送登录请求失败: %w", err)
	}
	resp, err := readResponse(br, req)
	if err != nil {
		return nil, fmt.Errorf("读取登录响应失败: %w", err)
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("读取登录响应体失败: %w", err)
	}
	storeCookies(cookies, resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("登录失败: HTTP %s %s", resp.Status, snippet(bodyBytes))
	}
	doc, perr := parseLoginDoc(bodyBytes)
	if perr != nil {
		return nil, fmt.Errorf("无法解析登录响应（HTTP %s）: %s", resp.Status, snippet(bodyBytes))
	}
	return doc, nil
}

func readResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	return http.ReadResponse(br, req)
}

func storeCookies(jar map[string]string, resp *http.Response) {
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 {
			delete(jar, c.Name)
			continue
		}
		if c.Value == "" {
			delete(jar, c.Name)
			continue
		}
		jar[c.Name] = c.Value
	}
}

func cookieHeader(jar map[string]string) string {
	if len(jar) == 0 {
		return ""
	}
	var b strings.Builder
	for k, v := range jar {
		if b.Len() > 0 {
			b.WriteString("; ")
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
	}
	return b.String()
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func tlsConfig(cfg *Config, peerPins *[32]byte) *tls.Config {
	tc := &tls.Config{
		ServerName:         cfg.serverName(),
		MinVersion:         tls.VersionTLS12,
		RootCAs:            cfg.RootCAs,
		InsecureSkipVerify: cfg.Insecure, //nolint:gosec // explicit user opt-in for self-signed servers
	}
	if peerPins != nil {
		tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return fmt.Errorf("服务器没有提供证书")
			}
			sum := sha256.Sum256(raw[0])
			if sum != *peerPins {
				return fmt.Errorf("服务器证书指纹不匹配")
			}
			return nil
		}
	}
	return tc
}

func hostOnly(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

func splitHostPort(addr string, defPort string) (string, string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err == nil {
		return host, port, nil
	}
	if strings.Contains(err.Error(), "missing port") {
		return addr, defPort, nil
	}
	return "", "", err
}
