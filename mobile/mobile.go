// Package mobile is the gomobile entry point used by the Android app.
//
// The Android VpnService establishes the TUN interface after Connect has
// negotiated the tunnel, then hands the raw fd to Attach. The service excludes
// its own package from the VPN (Builder.addDisallowedApplication), so the
// engine's sockets never need VpnService.protect.
package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hakureiyuyuko/keqvpnclient/internal/acproto"
	"github.com/hakureiyuyuko/keqvpnclient/internal/vpn"
	"golang.org/x/sys/unix"
)

// Protector is implemented by the Android app; it forwards to
// VpnService.protect(fd) so every engine socket bypasses the tunnel.
type Protector interface {
	Protect(fd int32) bool
}

var (
	protectorMu sync.RWMutex
	protector   Protector
)

// SetProtector installs (or clears, with nil) the socket protector.
func SetProtector(p Protector) {
	protectorMu.Lock()
	protector = p
	protectorMu.Unlock()
}

func protectControl(_, _ string, c syscall.RawConn) error {
	var failed bool
	err := c.Control(func(fd uintptr) {
		protectorMu.RLock()
		p := protector
		protectorMu.RUnlock()
		if p != nil && !p.Protect(int32(fd)) {
			failed = true
		}
	})
	if err != nil {
		return err
	}
	if failed {
		return fmt.Errorf("VpnService.protect(fd) 失败")
	}
	return nil
}

// Config is passed from Kotlin as JSON.
type Config struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
	Insecure bool   `json:"insecure"`
	MTU      int    `json:"mtu"`
}

type status struct {
	State     string   `json:"state"`
	Error     string   `json:"error"`
	Address   string   `json:"address"`
	Prefix    int      `json:"prefix"`
	DNS       []string `json:"dns"`
	MTU       int      `json:"mtu"`
	Server    string   `json:"server"`
	Username  string   `json:"username"`
	Rx        uint64   `json:"rx"`
	Tx        uint64   `json:"tx"`
	Connected bool     `json:"connected"`
}

var (
	mu        sync.Mutex
	engine    *vpn.Engine
	info      acproto.Info
	lastErr   string
	state     = "idle"
	attached  bool
	runCancel context.CancelFunc
	logBuf    logRing
)

func init() {
	logBuf.max = 400
}

func logf(format string, args ...any) {
	logBuf.add(time.Now().Format("15:04:05 ") + fmt.Sprintf(format, args...))
}

// Connect performs the webvpn login and CSTP handshake. It returns the tunnel
// parameters as JSON; the TUN interface has not been created yet.
func Connect(cfgJSON string) (string, error) {
	var c Config
	if err := json.Unmarshal([]byte(cfgJSON), &c); err != nil {
		return "", fmt.Errorf("参数无效: %w", err)
	}
	if c.Server == "" || c.Username == "" {
		return "", fmt.Errorf("服务器和用户名不能为空")
	}
	Disconnect()

	mtu := c.MTU
	if mtu <= 0 {
		mtu = 1400
	}
	logf("正在连接 %s …", c.Server)
	mu.Lock()
	state = "connecting"
	lastErr = ""
	mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	mu.Lock()
	runCancel = cancel
	mu.Unlock()
	defer cancel()

	e := vpn.New(acproto.Config{
		Server:   c.Server,
		Username: c.Username,
		Password: c.Password,
		Insecure: c.Insecure,
		Mobile:   true,
		MTU:      mtu,
		BaseMTU:  1500,
		Control:  protectControl,
		Logf:     logf,
	})
	e.SetStateFunc(func(state string, err error) {
		if state == "error" && err != nil {
			mu.Lock()
			lastErr = err.Error()
			mu.Unlock()
			logf("连接中断: %v", err)
		}
	})
	inf, err := e.Connect(ctx)
	if err != nil {
		e.Close()
		mu.Lock()
		lastErr = err.Error()
		state = "error"
		runCancel = nil
		mu.Unlock()
		return "", err
	}
	mu.Lock()
	engine = e
	info = inf
	state = "connected"
	attached = false
	mu.Unlock()
	logf("已登录，分配地址 %s/%d", inf.Address, inf.Prefix)
	return infoJSON(inf), nil
}

func infoJSON(inf acproto.Info) string {
	dns := make([]string, 0, len(inf.DNS))
	for _, d := range inf.DNS {
		dns = append(dns, d.String())
	}
	b, _ := json.Marshal(struct {
		Address  string   `json:"address"`
		Prefix   int      `json:"prefix"`
		DNS      []string `json:"dns"`
		MTU      int      `json:"mtu"`
		Server   string   `json:"server"`
		ServerIP string   `json:"server_ip"`
	}{inf.Address.String(), inf.Prefix, dns, inf.MTU, inf.Server, inf.ServerIP.String()})
	return string(b)
}

// Attach hands the VpnService TUN fd to the engine. Ownership of fd passes to
// Go: the caller must detach it from ParcelFileDescriptor first.
func Attach(fd int32) error {
	mu.Lock()
	e := engine
	mu.Unlock()
	if e == nil {
		_ = unix.Close(int(fd))
		return fmt.Errorf("尚未连接")
	}
	link := newFDLink(int(fd))
	if err := e.Attach(link); err != nil {
		_ = link.Close()
		return err
	}
	mu.Lock()
	attached = true
	mu.Unlock()
	logf("TUN 已挂载（fd=%d）", fd)
	return nil
}

// Disconnect closes the tunnel and TUN fd.
func Disconnect() {
	mu.Lock()
	e := engine
	engine = nil
	attached = false
	state = "idle"
	cancel := runCancel
	runCancel = nil
	mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if e != nil {
		e.Close()
		logf("已断开")
	}
}

// StatusJSON is polled by the UI. It never blocks on the network.
func StatusJSON() string {
	mu.Lock()
	e := engine
	inf := info
	errText := lastErr
	isAttached := attached
	mu.Unlock()

	st := status{Address: inf.Address.String(), Prefix: inf.Prefix, MTU: inf.MTU,
		Server: inf.Server, Username: inf.Username, Error: errText, State: "idle"}
	for _, d := range inf.DNS {
		st.DNS = append(st.DNS, d.String())
	}
	if e != nil {
		s, err := e.State()
		st.State = s
		if err != nil {
			st.Error = err.Error()
		}
		if s == "connected" && isAttached {
			st.Connected = true
		}
		rx, tx := e.Stats()
		st.Rx, st.Tx = rx, tx
	} else {
		mu.Lock()
		st.State = state
		mu.Unlock()
	}
	b, _ := json.Marshal(st)
	return string(b)
}

// Logs returns recent engine messages (oldest first).
func Logs() string {
	return strings.Join(logBuf.snapshot(), "\n")
}

// SetLastError lets the service report an error that happened above the Go
// layer (for example Builder.establish failing).
func SetLastError(msg string) {
	mu.Lock()
	lastErr = msg
	state = "error"
	mu.Unlock()
	logf("%s", msg)
}

// Version is shown in the Android UI.
func Version() string { return "0.1.0" }

// fdLink implements vpn.Link over an Android TUN fd using poll(2).
type fdLink struct {
	fd     int
	closed atomic.Bool
}

func newFDLink(fd int) *fdLink {
	_ = unix.SetNonblock(fd, true)
	return &fdLink{fd: fd}
}

func (l *fdLink) Read(p []byte) (int, error) {
	for {
		if l.closed.Load() {
			return 0, io.EOF
		}
		fds := []unix.PollFd{{Fd: int32(l.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, 500)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			if l.closed.Load() {
				return 0, io.EOF
			}
			return 0, err
		}
		if n == 0 {
			continue
		}
		r, err := unix.Read(l.fd, p)
		if err == unix.EAGAIN || err == unix.EINTR {
			continue
		}
		if r == 0 && err == nil {
			continue
		}
		return r, err
	}
}

func (l *fdLink) Write(p []byte) (int, error) {
	for {
		if l.closed.Load() {
			return 0, io.EOF
		}
		n, err := unix.Write(l.fd, p)
		if err == unix.EAGAIN {
			fds := []unix.PollFd{{Fd: int32(l.fd), Events: unix.POLLOUT}}
			if _, perr := unix.Poll(fds, 200); perr != nil && perr != unix.EINTR {
				return 0, perr
			}
			continue
		}
		if err == unix.EINTR {
			continue
		}
		return n, err
	}
}

func (l *fdLink) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	return unix.Close(l.fd)
}

// logRing is a tiny thread-safe ring buffer.
type logRing struct {
	mu   sync.Mutex
	max  int
	data []string
}

func (r *logRing) add(s string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.max <= 0 {
		r.max = 400
	}
	r.data = append(r.data, s)
	if len(r.data) > r.max {
		r.data = r.data[len(r.data)-r.max:]
	}
}

func (r *logRing) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.data))
	copy(out, r.data)
	return out
}
