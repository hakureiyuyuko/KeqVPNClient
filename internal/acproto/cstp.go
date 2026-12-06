// Package acproto implements the client side of the Cisco AnyConnect /
// OpenConnect SSL VPN protocol used by ocserv-go:
//
//	POST /auth  (webvpn login forms, XML responses, webvpn cookies)
//	CONNECT /CSTP (X-CSTP-* negotiation headers, then 8-byte CSTP framing)
//	DTLS data channel (Cisco "session resumption" keyed by X-DTLS-Master-Secret)
//
// The package is transport-agnostic: the caller supplies a dialer (and, on
// Android, a socket-protect hook) through Config.
package acproto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// CSTP frame header, identical to openconnect's cstp.c:
//
//	"STF" 0x01 | big-endian payload length (uint16) | type | 0x00
const (
	HeaderLen = 8

	magic0      = 'S'
	magic1      = 'T'
	magic2      = 'F'
	versionByte = 0x01
)

// MaxPayload is the largest accepted CSTP payload.
const MaxPayload = 64 * 1024

// Type is a CSTP packet type.
type Type uint8

const (
	TypeData       Type = 0
	TypeDPDReq     Type = 3
	TypeDPDResp    Type = 4
	TypeDisconnect Type = 5
	TypeKeepalive  Type = 7
	TypeCompressed Type = 8
	TypeTerminate  Type = 9
)

func (t Type) String() string {
	switch t {
	case TypeData:
		return "DATA"
	case TypeDPDReq:
		return "DPD-REQ"
	case TypeDPDResp:
		return "DPD-RESP"
	case TypeDisconnect:
		return "DISCONNECT"
	case TypeKeepalive:
		return "KEEPALIVE"
	case TypeCompressed:
		return "COMPRESSED"
	case TypeTerminate:
		return "TERMINATE"
	default:
		return fmt.Sprintf("TYPE(%d)", uint8(t))
	}
}

// ErrBadFrame reports a stream that is not CSTP.
var ErrBadFrame = errors.New("cstp: bad frame header")

// WriteFrame writes one CSTP frame. The header and payload are emitted with a
// single Write call: splitting them produces two TLS records, and peers that
// expect one record per frame will mis-parse the stream.
func WriteFrame(w io.Writer, typ Type, payload []byte, pos []byte) error {
	if len(payload) > MaxPayload {
		return errors.New("cstp: payload too large")
	}

	var buf []byte
	if pos != nil {
		// Caller-provided scratch space (at least HeaderLen+len(payload)).
		buf = pos[:HeaderLen+len(payload)]
	} else {
		buf = make([]byte, HeaderLen+len(payload))
	}
	buf[0], buf[1], buf[2], buf[3] = magic0, magic1, magic2, versionByte
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(payload)))
	buf[6] = byte(typ)
	buf[7] = 0
	copy(buf[HeaderLen:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadFrame reads one CSTP frame.
func ReadFrame(r io.Reader) (Type, []byte, error) {
	var h [HeaderLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	if h[0] != magic0 || h[1] != magic1 || h[2] != magic2 || h[3] != versionByte || h[7] != 0 {
		return 0, nil, fmt.Errorf("%w: %02x %02x %02x %02x", ErrBadFrame, h[0], h[1], h[2], h[3])
	}
	n := int(binary.BigEndian.Uint16(h[4:6]))
	if n > MaxPayload {
		return 0, nil, errors.New("cstp: frame too large")
	}
	typ := Type(h[6])
	if n == 0 {
		return typ, nil, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return typ, buf, nil
}

// WriteDTLS writes a DTLS datagram: one type byte followed by the payload.
func WriteDTLS(w io.Writer, typ Type, payload []byte) error {
	if len(payload) > MaxPayload {
		return errors.New("cstp: payload too large")
	}
	b := make([]byte, 1+len(payload))
	b[0] = byte(typ)
	copy(b[1:], payload)
	_, err := w.Write(b)
	return err
}

// ParseDTLS splits a DTLS datagram into type and payload.
func ParseDTLS(pkt []byte) (Type, []byte, error) {
	if len(pkt) < 1 {
		return 0, nil, ErrBadFrame
	}
	return Type(pkt[0]), pkt[1:], nil
}
