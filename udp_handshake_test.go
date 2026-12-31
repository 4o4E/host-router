package main

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"testing"
	"time"
)

func synV3() []byte {
	p := syn(0)
	p[6] = 0x10
	copy(p[16:], []byte{0, 1, 1, 1})
	return p
}

func replySYN(t *testing.T, dst *net.UDPConn, p []byte, ver uint16) []byte {
	t.Helper()
	check(t, dst.SetReadDeadline(time.Now().Add(time.Second)))
	b := make([]byte, 1500)
	n, from, err := dst.ReadFromUDP(b)
	check(t, err)
	if !bytes.Equal(p, b[:n]) {
		t.Fatal("modified SYN")
	}
	ack := make([]byte, 1232)
	copy(ack[:4], p[8:12])
	copy(ack[6:], []byte{0x10, 5, 7, 8, 9, 10, 4, 208, 4, 208, 0, 1})
	binary.BigEndian.PutUint16(ack[18:], ver)
	_, err = dst.WriteToUDP(ack, from)
	check(t, err)
	return ack
}

func TestUDPTwoLiveDesktops(t *testing.T) {
	for _, tc := range []struct {
		name   string
		va, vb uint16
	}{
		{"first v3", udpV3, 2}, {"second v3", 2, udpV3}, {"ambiguous", udpV3, udpV3}, {"neither", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, a := endpoint(t)
			_, b := endpoint(t)
			s, addr := start(t, &listenerConfig{})
			u := s.udp
			key := sessionKey{ip: netip.MustParseAddr("127.0.0.1")}
			for _, dst := range []*net.UDPConn{a, b} {
				sess := &udpRoute{target: dst.LocalAddr().(*net.UDPAddr), log: slog.Default()}
				u.register(key, sess)
				defer u.remove(key, sess)
			}
			c := dial(t, "udp", addr)
			p := synV3()
			send(t, c, p)
			x := replySYN(t, a, p, tc.va)
			y := replySYN(t, b, p, tc.vb)
			if tc.va == tc.vb {
				expectNoUDP(t, c.(*net.UDPConn))
				return
			}
			good, bad, reply := a, b, x
			if tc.vb == udpV3 {
				good, bad, reply = b, a, y
			}
			expect(t, c, reply)
			datagram(t, c, good, []byte("only the chosen host"))
			expectNoUDP(t, bad)
		})
	}
}

func TestUDPNoIDSingle(t *testing.T) {
	_, a := endpoint(t)
	s, addr := start(t, &listenerConfig{})
	key := sessionKey{ip: netip.MustParseAddr("127.0.0.1")}
	sess := &udpRoute{target: a.LocalAddr().(*net.UDPAddr), log: slog.Default()}
	s.udp.register(key, sess)
	defer s.udp.remove(key, sess)
	c := dial(t, "udp", addr)
	p := synV3()
	send(t, c, p)
	expect(t, c, replySYN(t, a, p, udpV3))
	datagram(t, c, a, []byte("single"))
}

func TestUDPV3WithSilentPeer(t *testing.T) {
	for _, version := range []uint16{udpV3, 2} {
		_, a := endpoint(t)
		_, b := endpoint(t)
		s, addr := start(t, &listenerConfig{})
		key := sessionKey{ip: netip.MustParseAddr("127.0.0.1")}
		for _, dst := range []*net.UDPConn{a, b} {
			sess := &udpRoute{target: dst.LocalAddr().(*net.UDPAddr), log: slog.Default()}
			s.udp.register(key, sess)
			defer s.udp.remove(key, sess)
		}
		c := dial(t, "udp", addr)
		p := synV3()
		send(t, c, p)
		ack := replySYN(t, a, p, version)
		check(t, b.SetReadDeadline(time.Now().Add(time.Second)))
		buf := make([]byte, 1500)
		n, _, err := b.ReadFromUDP(buf)
		check(t, err)
		if !bytes.Equal(p, buf[:n]) {
			t.Fatal("silent peer did not receive the same SYN")
		}
		expectNoUDP(t, c.(*net.UDPConn))
		check(t, c.SetReadDeadline(time.Now().Add(850*time.Millisecond)))
		if version == udpV3 {
			expect(t, c, ack)
			datagram(t, c, a, []byte("after timeout"))
			expectNoUDP(t, b)
		} else {
			if n, err := c.Read(buf); err == nil || n > 0 {
				t.Fatal("v2 alone must not be selected")
			}
		}
	}
}

func TestUDPComparisonRejectsStaleOrInvalidReply(t *testing.T) {
	for _, mode := range []string{"replaced backend", "bad ACK", "missing ACK flag", "short SYNEX"} {
		t.Run(mode, func(t *testing.T) {
			_, a := endpoint(t)
			_, b := endpoint(t)
			s, addr := start(t, &listenerConfig{})
			u := s.udp
			key := sessionKey{ip: netip.MustParseAddr("127.0.0.1")}
			first := &udpRoute{target: a.LocalAddr().(*net.UDPAddr)}
			second := &udpRoute{target: b.LocalAddr().(*net.UDPAddr)}
			u.register(key, first)
			u.register(key, second)
			defer u.remove(key, second)
			c := dial(t, "udp", addr)
			p := clientSyn(5)
			send(t, c, p)
			replySYN(t, a, p, udpV3)
			check(t, b.SetReadDeadline(time.Now().Add(time.Second)))
			data := make([]byte, 1500)
			n, from, err := b.ReadFromUDP(data)
			check(t, err)
			if !bytes.Equal(data[:n], p) {
				t.Fatal("modified SYN")
			}
			ack := make([]byte, 1232)
			copy(ack, p[8:12])
			copy(ack[6:], []byte{0x10, 5, 7, 8, 9, 10, 4, 208, 4, 208, 0, 1, 0, 2})
			switch mode {
			case "replaced backend":
				u.remove(key, first)
				first = &udpRoute{target: first.target}
				u.register(key, first)
			case "bad ACK":
				ack[3]++
			case "missing ACK flag":
				ack[7] = 1
			case "short SYNEX":
				ack = ack[:19]
			}
			defer u.remove(key, first)
			_, err = b.WriteToUDP(ack, from)
			check(t, err)
			expectNoUDP(t, c.(*net.UDPConn))
			waitState(t, u, 2, 0)
		})
	}
}
