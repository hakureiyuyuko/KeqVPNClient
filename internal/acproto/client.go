package acproto

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// DialFunc opens a TCP connection to addr (host:port).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Config describes one VPN connection attempt.
type Config struct {
	Server   string // host[:port], port defaults to 443
	Username string
	Password string

	// ServerName overrides the TLS SNI / certificate name (default: host).
	ServerName string
	// Insecure accepts any server certificate. Intended for self-signed
	// deployments; pair it with PinSHA256 whenever possible.
	Insecure bool
	// RootCAs replaces the system trust store (PEM bundle parsed by caller).
	RootCAs *x509.CertPool
	// PinSHA256 pins the leaf certificate: 64 hex chars, colons allowed.
	PinSHA256 string

	// MTU / BaseMTU are what we advertise in the CONNECT request.
	MTU     int
	BaseMTU int

	// Mobile marks the client as Android/iOS so the server applies its
	// mobile DPD / idle-timeout settings.
	Mobile bool
	// NoDTLS disables the UDP data channel even if the gateway offers it.
	NoDTLS bool

	Hostname  string
	UserAgent string

	// Control is called on every socket before connect. Android uses it to
	// call VpnService.protect(fd); desktop builds pass nil.
	Control func(network, address string, c syscall.RawConn) error
	// DialContext overrides the TCP dialer.
	DialContext DialFunc
	// Logf receives human-readable progress messages (optional).
	Logf func(format string, args ...any)
}

func (c *Config) serverName() string {
	if c.ServerName != "" {
		return c.ServerName
	}
	return hostOnly(c.Server)
}

func (c *Config) userAgent() string {
	if c.UserAgent != "" {
		return c.UserAgent
	}
	if c.Mobile {
		return "AnyConnect Android 5.0.05012"
	}
	return "AnyConnect Windows 4.10.07061"
}

func (c *Config) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

func (c *Config) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if c.DialContext != nil {
		return c.DialContext(ctx, network, addr)
	}
	d := &net.Dialer{
		Timeout:   20 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   c.Control,
	}
	return d.DialContext(ctx, network, addr)
}

// Info is the tunnel configuration handed down by the gateway.
type Info struct {
	Address  net.IP
	Netmask  net.IP
	Prefix   int
	DNS      []net.IP
	MTU      int
	BaseMTU  int
	DPD      time.Duration
	IdleTime time.Duration
	DTLS     *DTLSInfo
	Server   string
	ServerIP net.IP
	Username string
}

// DTLSInfo is the Cisco DTLS data channel negotiation result.
type DTLSInfo struct {
	SessionID []byte
	Port      int
	MTU       int
	DPD       time.Duration
	Secret    []byte
}

// Session is an authenticated CSTP tunnel. Packets() yields DATA/DPD frames
// from both the TCP control channel and the DTLS data channel.
type Session struct {
	cfg  Config
	info Info

	conn net.Conn
	br   *bufio.Reader

	writeMu sync.Mutex

	dtlsMu   sync.Mutex
	dtlsConn net.Conn
	dtlsPC   net.PacketConn
	lastUDP  atomic.Int64

	in     chan Packet
	errc   chan error
	done   chan struct{}
	closed atomic.Bool
	once   sync.Once
}

// Packet is one frame received from the gateway.
type Packet struct {
	Type    Type
	Payload []byte
	ViaDTLS bool
}

// Connect performs the webvpn login, CSTP CONNECT and starts reading frames.
// DTLS is started separately with StartDTLS once the packet consumer runs.
func Connect(ctx context.Context, cfg Config) (*Session, error) {
	if cfg.MTU <= 0 {
		cfg.MTU = 1400
	}
	if cfg.BaseMTU <= 0 {
		cfg.BaseMTU = 1500
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	if cfg.Hostname == "" {
		cfg.Hostname = "keqvpn"
	}
	if !strings.Contains(cfg.Server, ":") {
		cfg.Server = net.JoinHostPort(cfg.Server, "443")
	}

	var pin *[32]byte
	if strings.TrimSpace(cfg.PinSHA256) != "" {
		clean := strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(cfg.PinSHA256))
		raw, err := hex.DecodeString(clean)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("证书指纹格式不对（需要 64 位十六进制）")
		}
		var sum [32]byte
		copy(sum[:], raw)
		pin = &sum
	}

	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cfg.logf("连接 %s …", cfg.Server)
	raw, err := cfg.dial(dialCtx, "tcp", cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("连接服务器失败: %w", err)
	}

	tlsConn := tls.Client(raw, tlsConfig(&cfg, pin))
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("TLS 握手失败: %w", err)
	}
	state := tlsConn.ConnectionState()
	cfg.logf("TLS 已建立：%s（%s）", tlsVersionName(state.Version), state.CipherSuite)

	// Login and CONNECT must not hang forever on a silent gateway.
	_ = tlsConn.SetDeadline(time.Now().Add(60 * time.Second))
	defer func() { _ = tlsConn.SetDeadline(time.Time{}) }()

	br := bufio.NewReaderSize(tlsConn, 64*1024)
	cookies := map[string]string{}
	if _, err := login(ctx, tlsConn, br, &cfg, cookies); err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	cfg.logf("认证成功：%s", cfg.Username)

	info, err := connectCSTP(ctx, tlsConn, br, &cfg, cookies)
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}

	if a, ok := tlsConn.RemoteAddr().(*net.TCPAddr); ok {
		info.ServerIP = a.IP
	}
	s := &Session{
		cfg:  cfg,
		info: info,
		conn: tlsConn,
		br:   br,
		in:   make(chan Packet, 256),
		errc: make(chan error, 1),
		done: make(chan struct{}),
	}
	s.lastUDP.Store(time.Now().UnixNano())
	go s.readCSTP()
	cfg.logf("隧道已建立：本机 %s/%d，网关 %s", info.Address, info.Prefix, info.Server)
	return s, nil
}

func connectCSTP(ctx context.Context, conn net.Conn, br *bufio.Reader, cfg *Config, cookies map[string]string) (Info, error) {
	var info Info
	secret := make([]byte, 48)
	if _, err := rand.Read(secret); err != nil {
		return info, fmt.Errorf("生成 DTLS 主密钥失败: %w", err)
	}

	req := &http.Request{
		Method:     http.MethodConnect,
		URL:        &url.URL{Path: "/CSTP"},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Host:       cfg.Server,
		Header:     make(http.Header),
	}
	h := req.Header
	h.Set("User-Agent", cfg.userAgent())
	h.Set("Accept", "*/*")
	h.Set("Cookie", cookieHeader(cookies))
	h.Set("X-CSTP-Version", "1")
	h.Set("X-CSTP-Hostname", cfg.Hostname)
	h.Set("X-CSTP-MTU", strconv.Itoa(cfg.MTU))
	h.Set("X-CSTP-Base-MTU", strconv.Itoa(cfg.BaseMTU))
	h.Set("X-CSTP-Address-Type", "IPv4")
	h.Set("X-CSTP-Client-Bypass-Protocol", "false")
	h.Set("X-CSTP-Keepalive", "30")
	h.Set("X-CSTP-DPD", "30")
	if !cfg.NoDTLS {
		// The master secret is what the gateway seeds its DTLS session with.
		h.Set("X-DTLS-Master-Secret", hex.EncodeToString(secret))
		h.Set("X-DTLS12-CipherSuite", "ECDHE-RSA-AES256-GCM-SHA384")
		h.Set("X-DTLS-DPD", "30")
		h.Set("X-DTLS-Rekey-Method", "ssl")
	}
	if cfg.Mobile {
		h.Set("X-CSTP-Device-Platform", "android")
		h.Set("X-CSTP-License", "mobile")
	} else {
		h.Set("X-CSTP-Device-Platform", "win")
		h.Set("X-CSTP-License", "accept")
	}

	if err := req.Write(conn); err != nil {
		return info, fmt.Errorf("发送 CONNECT 失败: %w", err)
	}
	// The response headers are followed immediately by binary CSTP frames, so
	// br must be the same reader used from here on.
	resp, err := readResponse(br, req)
	if err != nil {
		return info, fmt.Errorf("读取 CONNECT 响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		body := readErrorBody(resp)
		return info, fmt.Errorf("隧道被拒绝: HTTP %s %s", resp.Status, snippet(body))
	}

	info.Address = net.ParseIP(strings.TrimSpace(resp.Header.Get("X-CSTP-Address")))
	info.Netmask = net.ParseIP(strings.TrimSpace(resp.Header.Get("X-CSTP-Netmask")))
	if info.Address == nil || info.Address.To4() == nil {
		return info, fmt.Errorf("服务器没有下发有效的 IPv4 地址（X-CSTP-Address=%q）", resp.Header.Get("X-CSTP-Address"))
	}
	if info.Netmask == nil || info.Netmask.To4() == nil {
		info.Netmask = net.IP{255, 255, 255, 0}
	}
	ones, bits := net.IPMask(info.Netmask.To4()).Size()
	if bits != 32 {
		ones = 24
	}
	info.Prefix = ones
	for _, d := range resp.Header.Values("X-CSTP-DNS") {
		if ip := net.ParseIP(strings.TrimSpace(d)); ip != nil {
			info.DNS = append(info.DNS, ip)
		}
	}
	info.MTU = atoiDefault(resp.Header.Get("X-CSTP-MTU"), cfg.MTU)
	info.BaseMTU = atoiDefault(resp.Header.Get("X-CSTP-Base-MTU"), cfg.BaseMTU)
	info.DPD = time.Duration(atoiDefault(resp.Header.Get("X-CSTP-DPD"), 30)) * time.Second
	info.IdleTime = time.Duration(atoiDefault(resp.Header.Get("X-CSTP-Idle-Timeout"), 0)) * time.Second
	info.Server = cfg.Server
	info.Username = cfg.Username

	if sidHex := strings.TrimSpace(resp.Header.Get("X-DTLS-Session-ID")); sidHex != "" && !cfg.NoDTLS {
		sid, derr := hex.DecodeString(sidHex)
		port := atoiDefault(resp.Header.Get("X-DTLS-Port"), 0)
		if derr == nil && len(sid) > 0 && port > 0 {
			info.DTLS = &DTLSInfo{
				SessionID: sid,
				Port:      port,
				MTU:       atoiDefault(resp.Header.Get("X-DTLS-MTU"), info.MTU),
				DPD:       time.Duration(atoiDefault(resp.Header.Get("X-DTLS-DPD"), 30)) * time.Second,
				Secret:    secret,
			}
		}
	}
	return info, nil
}

func readErrorBody(resp *http.Response) []byte {
	if resp.Body == nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return b
}

func atoiDefault(s string, def int) int {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "none") {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return def
	}
	return n
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("TLS 0x%04x", v)
	}
}
