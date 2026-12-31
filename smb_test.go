package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"testing/iotest"
	"time"
	"unicode/utf16"
)

func smbRequest(name string) []byte {
	le := binary.LittleEndian
	units := utf16.Encode([]rune(name))
	frame := make([]byte, 4+128+2*len(units))
	p := frame[4:]
	binary.BigEndian.PutUint32(frame, uint32(len(p)))
	copy(p, "\xfeSMB")
	le.PutUint16(p[4:], 64)
	le.PutUint16(p[64:], 36)
	le.PutUint16(p[66:], 2)
	le.PutUint32(p[92:], 104)
	le.PutUint16(p[96:], 2)
	le.PutUint16(p[100:], 0x0302)
	le.PutUint16(p[102:], 0x0311)
	// A six-byte preauthentication context and two bytes of alignment padding.
	le.PutUint16(p[104:], 1)
	le.PutUint16(p[106:], 6)
	le.PutUint16(p[112:], 1)
	le.PutUint16(p[116:], 1)
	le.PutUint16(p[120:], 5)
	le.PutUint16(p[122:], uint16(2*len(units)))
	for i, u := range units {
		le.PutUint16(p[128+2*i:], u)
	}
	return frame
}

func TestSMBNegotiate(t *testing.T) {
	frame := smbRequest("NAS.Example.com")
	got, name, err := readSMB(iotest.OneByteReader(bytes.NewReader(frame)))
	check(t, err)
	if name != "nas.example.com" || !bytes.Equal(got, frame) {
		t.Fatal(name)
	}
	for label, edit := range map[string]func([]byte){
		"old dialect": func(p []byte) { p[102] = 0 },
		"missing":     func(p []byte) { p[96] = 1 },
		"duplicate":   func(p []byte) { p[104] = 5; p[114] = 1 },
		"odd length":  func(p []byte) { p[122]-- },
		"overrun":     func(p []byte) { p[122] += 2 },
		"offset":      func(p []byte) { p[92] = 96 },
		"response":    func(p []byte) { p[16] = 1 },
	} {
		bad := bytes.Clone(frame[4:])
		edit(bad)
		if _, err := smbNetName(bad); err == nil {
			t.Errorf("accepted %s", label)
		}
	}
}

func TestSMBTunnel(t *testing.T) {
	front, _ := endpoint(t)
	back, _ := endpoint(t)
	s := &server{smbPrototype: true}
	s.apply(&config{Routes: map[string]string{"nas.test": back.Addr().String(), "loop.test": front.Addr().String()}})
	go s.serveTCP(front)
	deadline := time.Now().Add(3 * time.Second)
	check(t, back.SetDeadline(deadline))
	dial := func(name string) net.Conn {
		c, err := net.Dial("tcp", front.Addr().String())
		check(t, err)
		t.Cleanup(func() { c.Close() })
		check(t, c.SetDeadline(deadline))
		_, err = c.Write(smbRequest(name))
		check(t, err)
		return c
	}
	for _, name := range []string{"", "192.0.2.1", "unknown.test", "loop.test"} {
		c := dial(name)
		if _, err := c.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("%s: %v", name, err)
		}
	}
	c := dial("NAS.test")
	dst, err := back.Accept()
	check(t, err)
	defer dst.Close()
	check(t, dst.SetDeadline(deadline))
	want := smbRequest("NAS.test")
	buf := make([]byte, len(want))
	_, err = io.ReadFull(dst, buf)
	check(t, err)
	if !bytes.Equal(buf, want) {
		t.Fatal("changed negotiate request")
	}
	_, err = dst.Write(want)
	check(t, err)
	_, err = io.ReadFull(c, buf)
	check(t, err)
	if !bytes.Equal(buf, want) {
		t.Fatal("changed response")
	}
}
