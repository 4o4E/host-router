package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func endpoint(t *testing.T) (*net.TCPListener, *net.UDPConn) {
	t.Helper()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	t.Cleanup(func() { tcp.Close() })
	udp, err := net.ListenUDP("udp4", (*net.UDPAddr)(tcp.Addr().(*net.TCPAddr)))
	check(t, err)
	t.Cleanup(func() { udp.Close() })
	return tcp, udp
}

func start(t *testing.T, cfg *listenerConfig) (*server, string) {
	tcp, udp := endpoint(t)
	s := &server{udp: newUDPRouter(udp)}
	s.apply(&config{RDP: cfg})
	go s.serveTCP(tcp, rdpProtocol)
	go s.udp.serve()
	return s, tcp.Addr().String()
}

func request(id byte) []byte {
	b := []byte{3, 0, 0, 0, 0, 0xe0, 0, 0, 0x44, 0x55, 0}
	b = append(b, []byte("Cookie: mstshash=sample\r\n")...)
	if id == 0 {
		b = append(b, 1, 0, 8, 0, 11, 0, 0, 0)
	} else {
		b = append(b, 1, 8, 8, 0, 11, 0, 0, 0, 6, 0, 36, 0)
		b = append(b, bytes.Repeat([]byte{id}, 16)...)
		b = append(b, make([]byte, 16)...)
	}
	b[3], b[4] = byte(len(b)), byte(len(b)-5)
	return b
}

func syn(id byte) []byte {
	p := make([]byte, 1232)
	copy(p, []byte{255, 255, 255, 255, 0, 64, 0x08, 1, 1, 2, 3, 4, 4, 208, 4, 208})
	copy(p[16:], bytes.Repeat([]byte{id}, 16))
	return p
}

func dial(t *testing.T, proto, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout(proto, addr, 2*time.Second)
	check(t, err)
	t.Cleanup(func() { c.Close() })
	check(t, c.SetDeadline(time.Now().Add(4*time.Second)))
	return c
}

func expect(t *testing.T, c net.Conn, want []byte) {
	t.Helper()
	got := make([]byte, len(want))
	_, err := io.ReadFull(c, got)
	check(t, err)
	if !bytes.Equal(got, want) {
		t.Fatal("wrong payload or route")
	}
}

func send(t *testing.T, c net.Conn, p []byte) {
	t.Helper()
	_, err := c.Write(p)
	check(t, err)
}

func begin(t *testing.T, addr string, id byte) net.Conn {
	t.Helper()
	c := dial(t, "tcp", addr)
	send(t, c, request(id))
	expect(t, c, []byte{3, 0, 0, 19, 14, 0xd0, 0x44, 0x55, 0, 1, 0, 2, 3, 8, 0, 8, 0, 0, 0})
	return c
}

// Split the first handshake message across TLS records on the wire.
type fragmenter struct {
	net.Conn
	first bool
}

func (c *fragmenter) Write(p []byte) (int, error) {
	if c.first || len(p) < 20 {
		return c.Conn.Write(p)
	}
	c.first = true
	n := int(binary.BigEndian.Uint16(p[3:5]))
	if n <= 10 {
		return c.Conn.Write(p)
	}
	a, b := bytes.Clone(p[:5]), bytes.Clone(p[:5])
	binary.BigEndian.PutUint16(a[3:], 10)
	binary.BigEndian.PutUint16(b[3:], uint16(n-10))
	for _, part := range [][]byte{a, p[5:15], b, p[15:]} {
		if _, err := c.Conn.Write(part); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func establish(t *testing.T, addr, name string, id byte, listener *net.TCPListener, cert tls.Certificate) (*tls.Conn, *tls.Conn) {
	t.Helper()
	client := tls.Client(&fragmenter{Conn: begin(t, addr, id)}, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	result := make(chan error, 1)
	go func() { result <- client.Handshake() }()
	check(t, listener.SetDeadline(time.Now().Add(3*time.Second)))
	c, err := listener.Accept()
	check(t, err)
	t.Cleanup(func() { c.Close() })
	check(t, c.SetDeadline(time.Now().Add(4*time.Second)))
	expect(t, c, request(id))
	send(t, c, []byte{3, 0, 0, 19, 14, 0xd0, 0x44, 0x55, 0x12, 0x34, 0, 2, 0x1f, 8, 0, 8, 0, 0, 0})
	server := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
	check(t, server.Handshake())
	check(t, <-result)
	send(t, client, []byte(name))
	expect(t, server, []byte(name))
	send(t, server, []byte("reply"))
	expect(t, client, []byte("reply"))
	return client, server
}

func datagram(t *testing.T, c net.Conn, dst *net.UDPConn, p []byte) {
	t.Helper()
	send(t, c, p)
	check(t, dst.SetReadDeadline(time.Now().Add(time.Second)))
	buf := make([]byte, 1500)
	n, peer, err := dst.ReadFromUDP(buf)
	check(t, err)
	if !bytes.Equal(buf[:n], p) {
		t.Fatal("wrong UDP payload")
	}
	_, err = dst.WriteToUDP(p, peer)
	check(t, err)
	expect(t, c, p)
}

func expectNoUDP(t *testing.T, dst *net.UDPConn) {
	t.Helper()
	check(t, dst.SetReadDeadline(time.Now().Add(80*time.Millisecond)))
	if _, _, err := dst.ReadFrom(make([]byte, 1500)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected backend UDP result: %v", err)
	}
}

func TestSameSourceTwoDesktops(t *testing.T) {
	tmp := httptest.NewTLSServer(nil)
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	a, au := endpoint(t)
	b, bu := endpoint(t)
	s, addr := start(t, &listenerConfig{Routes: map[string]string{"a.test": a.Addr().String(), "b.test": b.Addr().String()}})
	c, d := establish(t, addr, "A.test", 1, a, cert)
	establish(t, addr, "b.test", 2, b, cert)
	ua, ub := dial(t, "udp", addr), dial(t, "udp", addr)
	missingID := syn(1)
	missingID[6] = 0
	send(t, ua, missingID)
	send(t, ua, syn(1)[:32])
	expectNoUDP(t, au)
	datagram(t, ua, au, syn(1))
	datagram(t, ub, bu, syn(2))
	// The same port and initial sequence cannot switch correlation IDs.
	send(t, ua, syn(2))
	expectNoUDP(t, au)
	expectNoUDP(t, bu)
	// A second channel and a retransmitted SYN belong to the same desktop.
	lossy := dial(t, "udp", addr)
	second := syn(1)
	second[6] |= 0x02
	datagram(t, lossy, au, second)
	datagram(t, ua, au, syn(1))
	s.apply(&config{RDP: &listenerConfig{Routes: map[string]string{"a.test": b.Addr().String()}}})
	datagram(t, ua, au, []byte("original A"))
	datagram(t, ub, bu, []byte("original B"))
	send(t, c, []byte("still A"))
	expect(t, d, []byte("still A"))
	c.Close()
	d.Close()
	deadline := time.Now().Add(time.Second)
	for {
		s.udp.mu.Lock()
		remaining := len(s.udp.flows)
		s.udp.mu.Unlock()
		if remaining == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("stale UDP mapping")
		}
		time.Sleep(time.Millisecond)
	}
	send(t, ua, []byte("late data"))
	send(t, lossy, second)
	expectNoUDP(t, au)
	establish(t, addr, "a.test", 3, b, cert)
	datagram(t, ua, bu, syn(3))
	datagram(t, ub, bu, []byte("still B"))
}

func TestRejectBeforeBackend(t *testing.T) {
	tcp, udp := endpoint(t)
	_, addr := start(t, &listenerConfig{Routes: map[string]string{"a.test": tcp.Addr().String()}})
	for _, name := range []string{"127.0.0.1", "unknown.test", ""} {
		c := tls.Client(begin(t, addr, 1), &tls.Config{ServerName: name, InsecureSkipVerify: true})
		if err := c.Handshake(); !errors.Is(err, io.EOF) {
			t.Fatalf("SNI %q: %v", name, err)
		}
	}
	c := dial(t, "tcp", addr)
	send(t, c, []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0})
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("SSL only: %v", err)
	}
	u := dial(t, "udp", addr)
	send(t, u, syn(1))
	send(t, u, []byte("unmapped"))
	check(t, tcp.SetDeadline(time.Now().Add(80*time.Millisecond)))
	if conn, err := tcp.Accept(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("backend TCP %v %v", conn, err)
	}
	expectNoUDP(t, udp)
}

func TestBackendNegotiation(t *testing.T) {
	if got, err := chooseNLA(3); err != nil || got != hybrid {
		t.Fatal(got, err)
	}
	for _, tc := range []struct {
		name               string
		kind, flags, value byte
	}{
		{"different protocol", 2, 3, hybrid},
		{"missing graphics capability", 2, 1, hybridEx},
		{"explicit refusal", 3, 0, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tcp, udp := endpoint(t)
			s, addr := start(t, &listenerConfig{Routes: map[string]string{"a.test": tcp.Addr().String()}})
			client := tls.Client(begin(t, addr, 1), &tls.Config{ServerName: "a.test", InsecureSkipVerify: true})
			result := make(chan error, 1)
			go func() { result <- client.Handshake() }()
			check(t, tcp.SetDeadline(time.Now().Add(time.Second)))
			backend, err := tcp.Accept()
			check(t, err)
			defer backend.Close()
			check(t, backend.SetDeadline(time.Now().Add(time.Second)))
			expect(t, backend, request(1))
			send(t, backend, []byte{3, 0, 0, 19, 14, 0xd0, 0x44, 0x55, 0, 1, 0, tc.kind, tc.flags, 8, 0, tc.value, 0, 0, 0})
			if n, err := backend.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("expected close before ClientHello, read %d bytes: %v", n, err)
			}
			if err := <-result; !errors.Is(err, io.EOF) {
				t.Fatalf("expected client disconnect, got %v", err)
			}
			waitForCleanup(t, s)
			send(t, dial(t, "udp", addr), syn(1))
			expectNoUDP(t, udp)
		})
	}
}

func TestConflictingCorrelationIDs(t *testing.T) {
	_, udp := endpoint(t)
	router := newUDPRouter(udp)
	src := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	key := sessionKey{src.Addr(), correlationID(syn(1)[16:32])}
	router.register(key, &udpRoute{target: udp.LocalAddr().(*net.UDPAddr)})
	router.register(key, &udpRoute{target: udp.LocalAddr().(*net.UDPAddr)})
	if _, err := router.route(src, syn(1)); err == nil {
		t.Fatal("ambiguous session accepted")
	}
}

func TestConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, bad := range []string{
		"listen: :3389\nroutes: {a.test: '127.0.0.1:3389'}",
		"log: {level: info}",
		"rdp: {listen: ':3389', routes: {A.test: '127.0.0.1:3389', a.test: '127.0.0.2:3389'}}",
		"smb: {listen: ':445', routes: {nas.test: '127.0.0.1:0'}}",
		"smb: {listen: ':445', routes: {}}",
	} {
		check(t, os.WriteFile(path, []byte(bad), 0600))
		if _, err := loadConfig(path); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, proto := range []string{"rdp", "smb"} {
		check(t, os.WriteFile(path, []byte(proto+": {listen: ':1234', routes: {a.test: '127.0.0.1:5678'}}"), 0600))
		cfg, err := loadConfig(path)
		check(t, err)
		if (cfg.RDP != nil) != (proto == "rdp") || (cfg.SMB != nil) != (proto == "smb") {
			t.Fatal(cfg)
		}
	}
}

func TestWildcardRoutes(t *testing.T) {
	cfg := listenerConfig{Listen: ":445", Routes: map[string]string{
		"*.Desktop.test": "pc:445", "*.dev.desktop.test": "dev:445",
		"admin.dev.desktop.test": "admin:445", "dev.desktop.test": "exact:445",
		"other.test": "other:445",
	}}
	check(t, cfg.validate())
	for name, want := range map[string]string{
		"desktop.test": "pc:445", "user.desktop.test": "pc:445", "a.b.user.desktop.test": "pc:445",
		"dev.desktop.test": "exact:445", "a.b.dev.desktop.test": "dev:445", "admin.dev.desktop.test": "admin:445",
		"user.admin.dev.desktop.test": "dev:445", "other.test": "other:445", "user.other.test": "",
		"otherdesktop.test": "", "desktop.test.evil": "", "*.desktop.test": "", ".desktop.test": "", "a..desktop.test": "", "bad/name.desktop.test": "",
	} {
		got, ok := cfg.lookup(name)
		if got != want || ok != (want != "") {
			t.Errorf("%q got %q, %v, want %q", name, got, ok, want)
		}
	}
	for _, key := range []string{"*", "*.", "*desktop.test", "pc.*.test", "*.*.test", "*..test", "*.127.0.0.1", "*.DESKTOP.TEST"} {
		bad := listenerConfig{Listen: ":445", Routes: map[string]string{"*.desktop.test": "pc:445", key: "other:445"}}
		if err := bad.validate(); err == nil {
			t.Errorf("accepted %q", key)
		}
	}
}

func TestSharedNameAndReload(t *testing.T) {
	rdp, udp := endpoint(t)
	smb, _ := endpoint(t)
	desktop, desktopUDP := endpoint(t)
	nas, _ := endpoint(t)
	path := filepath.Join(t.TempDir(), "config.yaml")
	write := func(r, b net.Listener, listen string) {
		text := fmt.Sprintf(`rdp:
  listen: %s
  routes:
    "*.HOME.test": %s
smb:
  listen: %s
  routes:
    "*.home.test": %s
log:
  level: debug
`, rdp.Addr(), r.Addr(), listen, b.Addr())
		check(t, os.WriteFile(path, []byte(text), 0600))
	}
	write(desktop, nas, smb.Addr().String())
	cfg, err := loadConfig(path)
	check(t, err)
	s := &server{udp: newUDPRouter(udp)}
	s.apply(cfg)
	go s.serveTCP(rdp, rdpProtocol)
	go s.serveTCP(smb, smbProtocol)
	go s.udp.serve()
	tmp := httptest.NewTLSServer(nil)
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	c, d := establish(t, rdp.Addr().String(), "a.USER.home.test", 1, desktop, cert)
	u := dial(t, "udp", rdp.Addr().String())
	datagram(t, u, desktopUDP, syn(1))
	share := func(target *net.TCPListener) (net.Conn, net.Conn) {
		client := dial(t, "tcp", smb.Addr().String())
		request := smbRequest("a.USER.HOME.test")
		send(t, client, request)
		check(t, target.SetDeadline(time.Now().Add(3*time.Second)))
		backend, err := target.Accept()
		check(t, err)
		t.Cleanup(func() { backend.Close() })
		check(t, backend.SetDeadline(time.Now().Add(3*time.Second)))
		expect(t, backend, request)
		send(t, backend, []byte("data"))
		expect(t, client, []byte("data"))
		return client, backend
	}
	f, g := share(nas)
	write(nas, desktop, ":1234")
	if err := s.reload(path); err == nil || s.cfg.Load() != cfg {
		t.Fatal("changed listener accepted")
	}
	write(nas, desktop, smb.Addr().String())
	check(t, s.reload(path))
	establish(t, rdp.Addr().String(), "home.test", 2, nas, cert)
	share(desktop)
	send(t, c, []byte("desktop"))
	expect(t, d, []byte("desktop"))
	send(t, f, []byte("share"))
	expect(t, g, []byte("share"))
	datagram(t, u, desktopUDP, []byte("original UDP"))
}

// Bound the test even if loop detection regresses. A third accept at the
// first router already proves it forwarded the returning ClientHello.
type loopListener struct {
	net.Listener
	remaining int
}

func (l *loopListener) Accept() (net.Conn, error) {
	if l.remaining == 0 {
		l.Close()
		return nil, net.ErrClosed
	}
	l.remaining--
	return l.Listener.Accept()
}

func waitForCleanup(t *testing.T, s *server) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for {
		active := false
		s.activeHellos.Range(func(_, _ any) bool {
			active = true
			return false
		})
		if !active {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("ClientHello still registered after disconnect")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestForwardingLoop(t *testing.T) {
	for _, mode := range []string{"self", "two routers"} {
		t.Run(mode, func(t *testing.T) {
			tcp, udp := endpoint(t)
			addr := tcp.Addr().String()
			target := addr
			var other *server
			if mode == "two routers" {
				other, target = start(t, &listenerConfig{Routes: map[string]string{"loop.test": addr}})
			}
			s := &server{udp: newUDPRouter(udp)}
			s.apply(&config{RDP: &listenerConfig{Routes: map[string]string{"loop.test": target}}})
			go s.serveTCP(&loopListener{tcp, 3}, rdpProtocol)

			// No Correlation ID, as with clients that only use TCP.
			c := dial(t, "tcp", addr)
			send(t, c, []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 11, 0, 0, 0})
			expect(t, c, []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 1, 0, 2, 3, 8, 0, 8, 0, 0, 0})
			client := tls.Client(&fragmenter{Conn: c}, &tls.Config{ServerName: "loop.test"})
			if err := client.Handshake(); !errors.Is(err, io.EOF) {
				t.Fatalf("expected immediate disconnect, got %v", err)
			}
			c.Close()
			if got := s.next.Load(); got != 2 {
				t.Fatalf("first router accepted %d connections, want original plus one return", got)
			}
			waitForCleanup(t, s)
			if other != nil {
				if got := other.next.Load(); got != 1 {
					t.Fatalf("second router accepted %d connections, want one", got)
				}
				waitForCleanup(t, other)
			}
		})
	}
}

func TestSameNameIndependentSessions(t *testing.T) {
	tmp := httptest.NewTLSServer(nil)
	cert := tmp.TLS.Certificates[0]
	tmp.Close()
	tcp, _ := endpoint(t)
	_, addr := start(t, &listenerConfig{Routes: map[string]string{"a.test": tcp.Addr().String()}})
	first, backend := establish(t, addr, "a.test", 1, tcp, cert)
	establish(t, addr, "a.test", 2, tcp, cert)
	send(t, first, []byte("first session"))
	expect(t, backend, []byte("first session"))
}

func TestHelloRandomAcrossRecords(t *testing.T) {
	var want clientRandom
	for i := range want {
		want[i] = byte(i)
	}
	payload := append([]byte{1, 0, 0, 34, 3, 3}, want[:]...)
	var records []byte
	for _, b := range payload {
		records = append(records, 22, 3, 3, 0, 1, b)
	}
	got, err := helloRandom(records)
	check(t, err)
	if got != want {
		t.Fatal("incorrect ClientHello random across record boundaries")
	}
	if _, err := helloRandom(records[:len(records)-1]); err == nil {
		t.Fatal("accepted incomplete ClientHello random")
	}
}
