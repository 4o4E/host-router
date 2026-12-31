package main

import (
	"bytes"
	"net"
	"net/http/httptest"
	"testing"
	"time"
)

// Match the observed client: UDP carries a correlation block, TCP does not.
func clientSyn(id byte) []byte {
	p := syn(id)
	p[6] |= 0x10
	p[11] = id
	copy(p[48:], []byte{0, 1, 1, 1})
	return p
}

func waitState(t *testing.T, u *udpRouter, sessions, flows int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		u.mu.Lock()
		n := 0
		for _, targets := range u.backends {
			for _, g := range targets {
				n += g.members
			}
		}
		m := len(u.flows)
		u.mu.Unlock()
		if n == sessions && m == flows {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("TCP/UDP counts %d/%d, want %d/%d", n, m, sessions, flows)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSharedBackend(t *testing.T) {
	tmp := httptest.NewTLSServer(nil)
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	tcp, udp := endpoint(t)
	s, addr := start(t, &listenerConfig{Routes: map[string]string{"win.test": tcp.Addr().String()}})
	a, ar := establish(t, addr, "win.test", 0, tcp, cert)
	ua, ub := dial(t, "udp", addr), dial(t, "udp", addr)
	p := clientSyn(1)
	send(t, ua, p)
	expect(t, ua, replySYN(t, udp, p, udpV3))
	b, br := establish(t, addr, "win.test", 0, tcp, cert)
	p = clientSyn(2)
	send(t, ub, p)
	expect(t, ub, replySYN(t, udp, p, udpV3))
	// Return the answers in reverse order. Sharing one upstream socket would mix the two clients.
	var peers []*net.UDPAddr
	for i, c := range []net.Conn{ua, ub} {
		payload := []byte{byte(i + 1)}
		send(t, c, payload)
		check(t, udp.SetReadDeadline(time.Now().Add(time.Second)))
		buf := make([]byte, 1500)
		n, peer, err := udp.ReadFromUDP(buf)
		check(t, err)
		if !bytes.Equal(buf[:n], payload) {
			t.Fatal("unexpected forwarded data")
		}
		peers = append(peers, peer)
	}
	if peers[0].Port == peers[1].Port {
		t.Fatal("UDP socket shared between clients")
	}
	for _, i := range []int{1, 0} {
		_, err := udp.WriteToUDP([]byte{byte(i + 3)}, peers[i])
		check(t, err)
	}
	expect(t, ua, []byte{3})
	expect(t, ub, []byte{4})
	a.Close()
	ar.Close()
	waitState(t, s.udp, 1, 2)
	datagram(t, ub, udp, []byte("B remains active"))
	b.Close()
	br.Close()
	waitState(t, s.udp, 0, 0)
	send(t, ub, []byte("after disconnect"))
	expectNoUDP(t, udp)
}

func TestSharedIdle(t *testing.T) {
	tmp := httptest.NewTLSServer(nil)
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	tcp, udp := endpoint(t)
	s, addr := start(t, &listenerConfig{Routes: map[string]string{"win.test": tcp.Addr().String()}})
	s.udp.mu.Lock()
	s.udp.idle = 240 * time.Millisecond
	s.udp.mu.Unlock()
	a, ar := establish(t, addr, "win.test", 0, tcp, cert)
	establish(t, addr, "win.test", 0, tcp, cert)
	ua, ub := dial(t, "udp", addr), dial(t, "udp", addr)
	datagram(t, ua, udp, clientSyn(1))
	datagram(t, ub, udp, clientSyn(2))
	a.Close()
	ar.Close()
	for i := 0; i < 5; i++ {
		time.Sleep(65 * time.Millisecond)
		datagram(t, ub, udp, []byte("active B"))
	}
	waitState(t, s.udp, 1, 1)
	send(t, ua, []byte("expired A"))
	expectNoUDP(t, udp)
	datagram(t, ub, udp, []byte("still B"))
}

func TestSharedWithDifferentBackend(t *testing.T) {
	tmp := httptest.NewTLSServer(nil)
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	tcp, udp := endpoint(t)
	other, otherUDP := endpoint(t)
	_, addr := start(t, &listenerConfig{Routes: map[string]string{"win.test": tcp.Addr().String(), "pc.test": other.Addr().String()}})
	establish(t, addr, "win.test", 0, tcp, cert)
	establish(t, addr, "win.test", 0, tcp, cert)
	establish(t, addr, "pc.test", 0, other, cert)
	c := dial(t, "udp", addr)
	syn := clientSyn(5)
	send(t, c, syn)
	ack := replySYN(t, udp, syn, udpV3)
	replySYN(t, otherUDP, syn, 2)
	expect(t, c, ack)
	datagram(t, c, udp, []byte("chosen once"))
	expectNoUDP(t, otherUDP)
}

func TestUDPCandidates(t *testing.T) {
	tmp := httptest.NewTLSServer(nil)
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	a, au := endpoint(t)
	b, bu := endpoint(t)
	d, du := endpoint(t)
	_, addr := start(t, &listenerConfig{Routes: map[string]string{"a.test": a.Addr().String(), "b.test": b.Addr().String(), "d.test": d.Addr().String()}})
	establish(t, addr, "a.test", 1, a, cert)
	establish(t, addr, "b.test", 0, b, cert)
	establish(t, addr, "d.test", 0, d, cert)
	// With no ID all three are candidates. No packet should reach a backend.
	c := dial(t, "udp", addr)
	send(t, c, synV3())
	expectNoUDP(t, au)
	expectNoUDP(t, bu)
	expectNoUDP(t, du)
	// A unique ID still wins, even when two other backends have anonymous sessions.
	datagram(t, c, au, clientSyn(1))
	expectNoUDP(t, bu)
	expectNoUDP(t, du)
}
