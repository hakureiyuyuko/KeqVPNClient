package acproto

import (
	"bytes"
	"testing"
)

func TestCSTPRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello ip packet")
	if err := WriteFrame(&buf, TypeData, payload, nil); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	typ, got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if typ != TypeData || !bytes.Equal(got, payload) {
		t.Fatalf("got type=%v payload=%q", typ, got)
	}
}

func TestCSTPRejectsGarbage(t *testing.T) {
	_, _, err := ReadFrame(bytes.NewReader([]byte("not cstp at all!")))
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestDTLSFraming(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteDTLS(&buf, TypeDPDReq, []byte{1, 2, 3}); err != nil {
		t.Fatalf("WriteDTLS: %v", err)
	}
	typ, payload, err := ParseDTLS(buf.Bytes())
	if err != nil {
		t.Fatalf("ParseDTLS: %v", err)
	}
	if typ != TypeDPDReq || !bytes.Equal(payload, []byte{1, 2, 3}) {
		t.Fatalf("got %v %v", typ, payload)
	}
}
