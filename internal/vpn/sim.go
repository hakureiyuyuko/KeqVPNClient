package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// SimLink is an in-process stand-in for an OS TUN device. Applications are
// simulated by Dial on a small gVisor stack; packets travel through the same
// engine path as a real TUN. It is used by `keqvpn-cli -simulate` for
// end-to-end diagnostics without root/administrator privileges.
type SimLink struct {
	st     *stack.Stack
	ep     *channel.Endpoint
	ctx    context.Context
	cancel context.CancelFunc
	closed sync.Once
}

// NewSimLink creates a simulated app-side network with the tunnel address.
func NewSimLink(addr net.IP, prefix, mtu int) (*SimLink, error) {
	if addr == nil || addr.To4() == nil {
		return nil, errors.New("无效的隧道地址")
	}
	if prefix <= 0 || prefix > 32 {
		prefix = 24
	}
	if mtu <= 0 {
		mtu = 1400
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	ep := channel.New(256, uint32(mtu), "")
	if err := st.CreateNIC(nicID, ep); err != nil {
		st.Close()
		return nil, fmt.Errorf("模拟 TUN 创建失败: %v", err)
	}
	ip4 := addr.To4()
	if err := st.AddProtocolAddress(nicID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{ip4[0], ip4[1], ip4[2], ip4[3]}), PrefixLen: prefix},
	}, stack.AddressProperties{}); err != nil {
		st.Close()
		return nil, fmt.Errorf("模拟 TUN 设置地址失败: %v", err)
	}
	st.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	ctx, cancel := context.WithCancel(context.Background())
	return &SimLink{st: st, ep: ep, ctx: ctx, cancel: cancel}, nil
}

// Read returns a packet emitted by the simulated application side.
func (l *SimLink) Read(buf []byte) (int, error) {
	pkt := l.ep.ReadContext(l.ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	view := pkt.ToView()
	n := copy(buf, view.AsSlice())
	view.Release()
	pkt.DecRef()
	return n, nil
}

// Write injects a packet towards the simulated applications.
func (l *SimLink) Write(pkt []byte) (int, error) {
	inject(l.ep, ipv4.ProtocolNumber, pkt)
	return len(pkt), nil
}

// Close stops the simulation.
func (l *SimLink) Close() error {
	l.closed.Do(func() {
		l.cancel()
		l.ep.Close()
		l.st.Close()
	})
	return nil
}

// DialContext simulates an application connecting through the tunnel.
// host must be an IP literal (the simulation has no DNS resolver).
func (l *SimLink) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("端口无效: %q", portStr)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("模拟模式只支持 IPv4 地址: %q", host)
	}
	p4 := ip.To4()
	dst := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4([4]byte{p4[0], p4[1], p4[2], p4[3]}),
		Port: uint16(port),
	}
	switch network {
	case "tcp", "tcp4":
		return gonet.DialContextTCP(ctx, l.st, dst, ipv4.ProtocolNumber)
	case "udp", "udp4":
		return gonet.DialUDP(l.st, nil, &dst, ipv4.ProtocolNumber)
	default:
		return nil, fmt.Errorf("不支持的网络: %s", network)
	}
}
