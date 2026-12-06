package acproto

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pion/dtls/v3"
)

// Packets returns the inbound frame stream. It is closed only when the
// session is closed; read Errors() for the failure reason.
func (s *Session) Packets() <-chan Packet { return s.in }

// Errors yields the first fatal TCP-level error.
func (s *Session) Errors() <-chan error { return s.errc }

// Info returns the negotiated tunnel parameters.
func (s *Session) Info() Info { return s.info }

// Done is closed when the session is closed locally.
func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) readCSTP() {
	for {
		typ, payload, err := ReadFrame(s.br)
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case s.errc <- fmt.Errorf("CSTP 读取失败: %w", err):
			default:
			}
			s.Close()
			return
		}
		if !s.deliver(Packet{Type: typ, Payload: payload}) {
			return
		}
	}
}

func (s *Session) deliver(p Packet) bool {
	select {
	case s.in <- p:
		return true
	case <-s.done:
		return false
	}
}

// dtlsUsable reports whether data may be sent over DTLS. Mirror ocserv's
// switch-to-tcp behaviour: once nothing has arrived on UDP for 3×DPD, use TCP
// until a datagram proves the path is alive again.
func (s *Session) dtlsUsable() bool {
	s.dtlsMu.Lock()
	c := s.dtlsConn
	s.dtlsMu.Unlock()
	if c == nil {
		return false
	}
	dpd := s.info.DPD
	if dpd <= 0 {
		dpd = 30 * time.Second
	}
	return time.Since(time.Unix(0, s.lastUDP.Load())) <= 3*dpd
}

// StartDTLS performs the Cisco DTLS resumed handshake described by the
// CONNECT response. It blocks until the handshake succeeds or fails; call it
// from a goroutine. Failure is not fatal: the tunnel keeps running over TCP.
func (s *Session) StartDTLS(ctx context.Context) error {
	d := s.info.DTLS
	if d == nil {
		return errors.New("服务器未提供 DTLS 会话")
	}
	remoteTCP, ok := s.conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return errors.New("无法确定服务器地址")
	}
	network := "udp4"
	ip := remoteTCP.IP.To4()
	if ip == nil {
		network = "udp6"
		ip = remoteTCP.IP
	}
	raddr := &net.UDPAddr{IP: ip, Port: d.Port}

	lc := net.ListenConfig{Control: s.cfg.Control}
	pc, err := lc.ListenPacket(ctx, network, ":0")
	if err != nil {
		return fmt.Errorf("创建 DTLS socket 失败: %w", err)
	}

	var peerCerts [][]byte
	if tc, ok := s.conn.(*tls.Conn); ok {
		for _, c := range tc.ConnectionState().PeerCertificates {
			peerCerts = append(peerCerts, c.Raw)
		}
	}
	// A synthetic session keyed by anything: the client only has one session
	// per connection and the store's Get ignores the key.
	store := &staticStore{sess: dtls.Session{
		ID:                   d.SessionID,
		Secret:               d.Secret,
		Version:              1,
		IsClient:             true,
		CipherSuiteID:        dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		ExtendedMasterSecret: false,
		PeerCertificates:     peerCerts,
	}}

	dcfg := &dtls.Config{
		ServerName:           s.cfg.serverName(),
		InsecureSkipVerify:   s.cfg.Insecure, //nolint:gosec // explicit opt-in
		RootCAs:              s.cfg.RootCAs,
		CipherSuites:         []dtls.CipherSuiteID{dtls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
		ExtendedMasterSecret: dtls.DisableExtendedMasterSecret,
		SessionStore:         store,
		MTU:                  d.MTU,
	}
	// Respect context cancellation while the handshake runs.
	hsDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = pc.Close()
		case <-hsDone:
		}
	}()
	conn, err := dtls.Client(pc, raddr, dcfg)
	close(hsDone)
	if err != nil {
		_ = pc.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("DTLS 握手失败: %w", err)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		_ = pc.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("DTLS 握手失败: %w", err)
	}
	if s.closed.Load() {
		_ = conn.Close()
		_ = pc.Close()
		return net.ErrClosed
	}

	s.dtlsMu.Lock()
	s.dtlsConn = conn
	s.dtlsPC = pc
	s.dtlsMu.Unlock()
	s.lastUDP.Store(time.Now().UnixNano())
	st, _ := conn.ConnectionState()
	s.cfg.logf("DTLS 数据通道已建立（UDP %d，套件=%04x，会话ID=%x）", d.Port, uint16(st.CipherSuiteID), st.SessionID)
	go s.readDTLS(conn, pc)
	return nil
}

func (s *Session) readDTLS(conn net.Conn, pc net.PacketConn) {
	buf := make([]byte, 65536)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			s.dtlsMu.Lock()
			if s.dtlsConn == conn {
				s.dtlsConn = nil
			}
			s.dtlsMu.Unlock()
			_ = conn.Close()
			_ = pc.Close()
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			s.cfg.logf("DTLS 中断，数据回落到 TCP：%v", err)
			return
		}
		s.lastUDP.Store(time.Now().UnixNano())
		if n == 0 {
			continue
		}
		typ, payload, perr := ParseDTLS(buf[:n])
		if perr != nil {
			continue
		}
		// Copy: buf is reused.
		p := make([]byte, len(payload))
		copy(p, payload)
		if !s.deliver(Packet{Type: typ, Payload: p, ViaDTLS: true}) {
			return
		}
	}
}

// WriteData sends an IP packet, preferring DTLS when it is healthy.
func (s *Session) WriteData(payload []byte) error {
	if s.dtlsUsable() {
		if err := s.writeDTLS(TypeData, payload); err == nil {
			return nil
		}
	}
	return s.writeTCP(TypeData, payload)
}

// WriteControl sends a control frame. DPD replies must use the same transport
// the request arrived on; pass viaDTLS from Packet.ViaDTLS.
func (s *Session) WriteControl(typ Type, payload []byte, viaDTLS bool) error {
	if viaDTLS && s.dtlsUsable() {
		if err := s.writeDTLS(typ, payload); err == nil {
			return nil
		}
	}
	return s.writeTCP(typ, payload)
}

func (s *Session) writeTCP(typ Type, payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return net.ErrClosed
	}
	return WriteFrame(s.conn, typ, payload, nil)
}

func (s *Session) writeDTLS(typ Type, payload []byte) error {
	s.dtlsMu.Lock()
	c := s.dtlsConn
	s.dtlsMu.Unlock()
	if c == nil {
		return errors.New("DTLS 未建立")
	}
	if err := WriteDTLS(c, typ, payload); err != nil {
		s.dtlsMu.Lock()
		if s.dtlsConn == c {
			s.dtlsConn = nil
		}
		s.dtlsMu.Unlock()
		_ = c.Close()
		return err
	}
	s.lastUDP.Store(time.Now().UnixNano())
	return nil
}

// Disconnect tells the gateway we are leaving (best effort), then closes.
func (s *Session) Disconnect(reason string) {
	_ = s.writeTCP(TypeDisconnect, []byte(reason))
	s.Close()
}

// Close tears the session down.
func (s *Session) Close() {
	s.once.Do(func() {
		s.closed.Store(true)
		close(s.done)
		if s.conn != nil {
			_ = s.conn.Close()
		}
		s.dtlsMu.Lock()
		if s.dtlsConn != nil {
			_ = s.dtlsConn.Close()
			s.dtlsConn = nil
		}
		if s.dtlsPC != nil {
			_ = s.dtlsPC.Close()
			s.dtlsPC = nil
		}
		s.dtlsMu.Unlock()
	})
}

type staticStore struct {
	mu   sync.Mutex
	sess dtls.Session
}

func (s *staticStore) Get([]byte) (dtls.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sess.ID) == 0 {
		return dtls.Session{}, errors.New("no session")
	}
	return s.sess, nil
}

func (s *staticStore) Set(_ []byte, sess dtls.Session) error {
	s.mu.Lock()
	s.sess = sess
	s.mu.Unlock()
	return nil
}

func (s *staticStore) Del([]byte) error {
	s.mu.Lock()
	s.sess = dtls.Session{}
	s.mu.Unlock()
	return nil
}
