// Package vpn glues the AnyConnect protocol to a userspace TCP/IP stack and an
// operating-system TUN device (Wintun on Windows, VpnService fd on Android).
//
// Two gVisor stacks are used:
//
//	appStack: NIC bridged to the TUN device. It terminates the applications'
//	          TCP/UDP connections (forwarders). No local address, because every
//	          packet - including replies to apps - must be written back to TUN.
//	vpnStack: NIC bridged to the CSTP/DTLS tunnel. Relay sockets dial through
//	          it, so outbound packets leave via the VPN.
//
// TCP/UDP relay copies between the two endpoints.
package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hakureiyuyuko/keqvpnclient/internal/acproto"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Link is a TUN-like packet device: Read returns one IP packet, Write sends one.
type Link interface {
	Read(buf []byte) (int, error)
	Write(pkt []byte) (int, error)
	Close() error
}

const nicID tcpip.NICID = 1

// Engine owns one VPN connection. Typical lifecycle:
//
//	e := vpn.New(cfg)
//	info, err := e.Connect(ctx)   // login + CSTP (+DTLS)
//	link := ...                   // create Wintun/VpnService using info
//	e.Attach(link)                // start forwarding
//	...
//	e.Close()
type Engine struct {
	cfg  acproto.Config
	logf func(string, ...any)

	mu    sync.Mutex
	sess  *acproto.Session
	info  acproto.Info
	link  Link
	app   *stack.Stack
	vpn   *stack.Stack
	appEP *channel.Endpoint
	vpnEP *channel.Endpoint

	ctx    context.Context
	cancel context.CancelFunc

	stateMu sync.RWMutex
	state   string
	lastErr error
	onState func(string, error)

	rx atomic.Uint64
	tx atomic.Uint64
}

// New creates an engine. The caller must call Connect and Attach.
func New(cfg acproto.Config) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Engine{cfg: cfg, logf: logf, ctx: ctx, cancel: cancel, state: "idle"}
}

// SetStateFunc installs a callback for asynchronous state changes.
func (e *Engine) SetStateFunc(f func(state string, err error)) {
	e.stateMu.Lock()
	e.onState = f
	e.stateMu.Unlock()
}

// State returns the current state and last error.
func (e *Engine) State() (string, error) {
	e.stateMu.RLock()
	defer e.stateMu.RUnlock()
	return e.state, e.lastErr
}

func (e *Engine) setState(s string, err error) {
	e.stateMu.Lock()
	e.state = s
	e.lastErr = err
	f := e.onState
	e.stateMu.Unlock()
	if f != nil {
		f(s, err)
	}
}

// Connect authenticates and opens the CSTP (and, when offered, DTLS) tunnel.
func (e *Engine) Connect(ctx context.Context) (acproto.Info, error) {
	e.setState("connecting", nil)
	s, err := acproto.Connect(ctx, e.cfg)
	if err != nil {
		e.setState("error", err)
		return acproto.Info{}, err
	}
	e.mu.Lock()
	e.sess = s
	e.info = s.Info()
	e.mu.Unlock()

	go e.readLoop(s)
	go e.keepaliveLoop(s)
	if s.Info().DTLS != nil {
		go func() {
			dctx, cancel := context.WithTimeout(e.ctx, 15*time.Second)
			defer cancel()
			if err := s.StartDTLS(dctx); err != nil {
				e.logf("DTLS 不可用，继续使用 TCP：%v", err)
			}
		}()
	}
	e.setState("connected", nil)
	return s.Info(), nil
}

// Info returns the negotiated tunnel parameters.
func (e *Engine) Info() acproto.Info {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.info
}

// Attach starts forwarding between link and the tunnel.
func (e *Engine) Attach(link Link) error {
	e.mu.Lock()
	if e.sess == nil {
		e.mu.Unlock()
		_ = link.Close()
		return errors.New("尚未连接")
	}
	if e.link != nil {
		e.mu.Unlock()
		_ = link.Close()
		return errors.New("已经挂载了 TUN")
	}
	e.link = link
	info := e.info
	sess := e.sess
	e.mu.Unlock()

	app, appEP, vpnStack, vpnEP, err := newStacks(info, e.logf)
	if err != nil {
		_ = link.Close()
		return err
	}
	e.mu.Lock()
	e.app, e.appEP = app, appEP
	e.vpn, e.vpnEP = vpnStack, vpnEP
	e.mu.Unlock()

	// TUN -> app stack.
	e.goroutine("tun-read", func() {
		buf := make([]byte, info.MTU+128)
		for {
			n, err := link.Read(buf)
			if err != nil {
				if e.ctx.Err() != nil {
					return
				}
				e.fail(fmt.Errorf("读取 TUN 失败: %w", err))
				return
			}
			if n > 0 {
				inject(appEP, 0, buf[:n])
			}
		}
	})
	// app stack -> TUN (replies to local applications).
	e.goroutine("tun-write", func() {
		for {
			pkt := appEP.ReadContext(e.ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			if data := view.AsSlice(); len(data) > 0 {
				if _, err := link.Write(data); err != nil && e.ctx.Err() == nil {
					e.logf("写 TUN 失败: %v", err)
				}
			}
			view.Release()
			pkt.DecRef()
		}
	})
	// VPN stack -> tunnel.
	e.goroutine("vpn-write", func() { e.pumpVPN(vpnEP, sess) })
	e.setState("connected", nil)
	return nil
}

func newStacks(info acproto.Info, logf func(string, ...any)) (*stack.Stack, *channel.Endpoint, *stack.Stack, *channel.Endpoint, error) {
	if info.MTU <= 0 {
		info.MTU = 1400
	}

	// VPN-side stack: owns the tunnel address and dials outbound sockets.
	vpnStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	vpnEP := channel.New(1024, uint32(info.MTU), "")
	if err := vpnStack.CreateNIC(nicID, vpnEP); err != nil {
		vpnStack.Close()
		return nil, nil, nil, nil, fmt.Errorf("创建 VPN 网卡失败: %v", err)
	}
	ip4 := info.Address.To4()
	if ip4 == nil {
		vpnStack.Close()
		return nil, nil, nil, nil, errors.New("隧道地址无效")
	}
	addr := tcpip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]})
	prefix := info.Prefix
	if prefix <= 0 || prefix > 32 {
		prefix = 24
	}
	if err := vpnStack.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: addr, PrefixLen: prefix},
	}, stack.AddressProperties{}); err != nil {
		vpnStack.Close()
		return nil, nil, nil, nil, fmt.Errorf("设置隧道地址失败: %v", err)
	}
	vpnStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	// Application-side stack: no local address; everything is spoofed and the
	// packet stream is bridged to/from the OS TUN.
	appStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	appEP := channel.New(1024, uint32(info.MTU), "")
	if err := appStack.CreateNIC(nicID, appEP); err != nil {
		appStack.Close()
		vpnStack.Close()
		return nil, nil, nil, nil, fmt.Errorf("创建 TUN 栈失败: %v", err)
	}
	if err := appStack.SetPromiscuousMode(nicID, true); err != nil {
		appStack.Close()
		vpnStack.Close()
		return nil, nil, nil, nil, fmt.Errorf("设置混杂模式失败: %v", err)
	}
	if err := appStack.SetSpoofing(nicID, true); err != nil {
		appStack.Close()
		vpnStack.Close()
		return nil, nil, nil, nil, fmt.Errorf("设置地址伪装失败: %v", err)
	}
	appStack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	tf := tcp.NewForwarder(appStack, 64*1024, 4096, func(r *tcp.ForwarderRequest) {
		handleTCP(vpnStack, r, logf)
	})
	appStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(appStack, func(r *udp.ForwarderRequest) bool {
		return handleUDP(vpnStack, r, logf)
	})
	appStack.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)

	return appStack, appEP, vpnStack, vpnEP, nil
}

func handleTCP(dialStack *stack.Stack, r *tcp.ForwarderRequest, logf func(string, ...any)) {
	id := r.ID()
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		return
	}
	r.Complete(false)
	app := gonet.NewTCPConn(&wq, ep)

	go func() {
		defer app.Close()
		dst := tcpip.FullAddress{NIC: nicID, Addr: id.LocalAddress, Port: id.LocalPort}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, err := gonet.DialContextTCP(ctx, dialStack, dst, ipv4.ProtocolNumber)
		if err != nil {
			logf("出网 TCP 连接失败 %v:%d: %v", id.LocalAddress, id.LocalPort, err)
			return
		}
		defer out.Close()
		relay(app, out)
	}()
}

func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func handleUDP(dialStack *stack.Stack, r *udp.ForwarderRequest, logf func(string, ...any)) bool {
	id := r.ID()
	var wq waiter.Queue
	ep, err := r.CreateEndpoint(&wq)
	if err != nil {
		return false
	}
	app := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer app.Close()
		dst := tcpip.FullAddress{NIC: nicID, Addr: id.LocalAddress, Port: id.LocalPort}
		out, derr := gonet.DialUDP(dialStack, nil, &dst, ipv4.ProtocolNumber)
		if derr != nil {
			logf("出网 UDP 连接失败 %v:%d: %v", id.LocalAddress, id.LocalPort, derr)
			return
		}
		defer out.Close()
		relayUDP(app, out)
	}()
	return true
}

func relayUDP(a, b *gonet.UDPConn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src *gonet.UDPConn) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 65535)
		for {
			_ = src.SetReadDeadline(time.Now().Add(2 * time.Minute))
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// inject hands one IPv4 packet to a stack's NIC.
func inject(ep *channel.Endpoint, _ tcpip.NetworkProtocolNumber, pkt []byte) {
	if ep == nil || len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(append([]byte(nil), pkt...)),
	})
	ep.InjectInbound(ipv4.ProtocolNumber, pb)
	pb.DecRef()
}

func (e *Engine) readLoop(s *acproto.Session) {
	for {
		select {
		case <-e.ctx.Done():
			return
		case err := <-s.Errors():
			if err != nil {
				e.fail(fmt.Errorf("隧道断开: %w", err))
			}
			return
		case p, ok := <-s.Packets():
			if !ok {
				return
			}
			switch p.Type {
			case acproto.TypeData:
				e.rx.Add(uint64(len(p.Payload)))
				e.mu.Lock()
				ep := e.vpnEP
				e.mu.Unlock()
				inject(ep, ipv4.ProtocolNumber, p.Payload)
			case acproto.TypeDPDReq:
				_ = s.WriteControl(acproto.TypeDPDResp, p.Payload, p.ViaDTLS)
			case acproto.TypeKeepalive:
				_ = s.WriteControl(acproto.TypeKeepalive, nil, p.ViaDTLS)
			case acproto.TypeDisconnect, acproto.TypeTerminate:
				e.fail(fmt.Errorf("服务器断开连接: %s", string(p.Payload)))
				return
			}
		}
	}
}

// pumpVPN drains the VPN stack into the tunnel. Started after Attach.
func (e *Engine) pumpVPN(ep *channel.Endpoint, s *acproto.Session) {
	for {
		pkt := ep.ReadContext(e.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		data := view.AsSlice()
		n := len(data)
		if n > 0 {
			if err := s.WriteData(data); err != nil && e.ctx.Err() == nil {
				e.logf("发送失败: %v", err)
			} else {
				e.tx.Add(uint64(n))
			}
		}
		view.Release()
		pkt.DecRef()
	}
}

func (e *Engine) keepaliveLoop(s *acproto.Session) {
	dpd := s.Info().DPD
	if dpd <= 0 {
		dpd = 30 * time.Second
	}
	interval := dpd / 2
	if interval < 10*time.Second {
		interval = 10 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-s.Done():
			return
		case <-t.C:
			_ = s.WriteControl(acproto.TypeDPDReq, nil, false)
			_ = s.WriteControl(acproto.TypeDPDReq, nil, true)
		}
	}
}

func (e *Engine) goroutine(name string, f func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				e.logf("%s panic: %v", name, r)
			}
		}()
		f()
	}()
}

func (e *Engine) fail(err error) {
	e.logf("%v", err)
	e.setState("error", err)
	e.cancel()
	e.mu.Lock()
	s := e.sess
	e.mu.Unlock()
	if s != nil {
		s.Close()
	}
}

// Close tears down the tunnel and the TUN device.
func (e *Engine) Close() {
	e.cancel()
	e.mu.Lock()
	s := e.sess
	link := e.link
	app, vpnStack := e.app, e.vpn
	appEP, vpnEP := e.appEP, e.vpnEP
	e.sess, e.link, e.app, e.vpn, e.appEP, e.vpnEP = nil, nil, nil, nil, nil, nil
	e.mu.Unlock()

	if s != nil {
		s.Disconnect("client closing")
	}
	if appEP != nil {
		appEP.Close()
	}
	if vpnEP != nil {
		vpnEP.Close()
	}
	if app != nil {
		app.Close()
	}
	if vpnStack != nil {
		vpnStack.Close()
	}
	if link != nil {
		_ = link.Close()
	}
	e.setState("idle", nil)
}

// Stats returns bytes received from and sent to the tunnel.
func (e *Engine) Stats() (rx, tx uint64) {
	return e.rx.Load(), e.tx.Load()
}
