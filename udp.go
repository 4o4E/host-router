package main

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"
)

type sessionKey struct {
	ip netip.Addr
	id correlationID
}

// A route belongs either to a single identified TCP session or to all
// connections from one client IP to the same Windows endpoint.
type udpRoute struct {
	target    *net.UDPAddr
	log       *slog.Logger
	flows     int
	members   int // TCP connections on a shared route, zero for an exact match
	withoutID int
}

func (r *udpRoute) full() bool { return r.flows >= 8*max(1, r.members) }

type udpFlow struct {
	owner  *udpRoute
	socket *net.UDPConn
	hello  udpHello
	last   time.Time
	expiry *time.Timer
}

type udpRouter struct {
	listener *net.UDPConn
	mu       sync.Mutex
	sessions map[sessionKey]map[*udpRoute]struct{}
	backends map[netip.Addr]map[netip.AddrPort]*udpRoute
	flows    map[netip.AddrPort]*udpFlow
	pending  map[netip.AddrPort]bool
	idle     time.Duration
}

func newUDPRouter(listener *net.UDPConn) *udpRouter {
	return &udpRouter{
		listener: listener,
		sessions: make(map[sessionKey]map[*udpRoute]struct{}),
		backends: make(map[netip.Addr]map[netip.AddrPort]*udpRoute),
		flows:    make(map[netip.AddrPort]*udpFlow),
		pending:  make(map[netip.AddrPort]bool),
		idle:     90 * time.Second,
	}
}

func (u *udpRouter) register(key sessionKey, s *udpRoute) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.backends[key.ip] == nil {
		u.backends[key.ip] = make(map[netip.AddrPort]*udpRoute)
	}
	targets := u.backends[key.ip]
	dst := s.target.AddrPort()
	g := targets[dst]
	if g == nil {
		g = &udpRoute{target: s.target, log: slog.With("client_ip", key.ip)}
		targets[dst] = g
	}
	g.members++
	if key.id == (correlationID{}) {
		g.withoutID++
		return
	}
	if u.sessions[key] == nil {
		u.sessions[key] = make(map[*udpRoute]struct{})
	}
	u.sessions[key][s] = struct{}{}
}

func (u *udpRouter) remove(key sessionKey, s *udpRoute) {
	u.mu.Lock()
	defer u.mu.Unlock()
	targets := u.backends[key.ip]
	dst := s.target.AddrPort()
	g := targets[dst]
	if key.id == (correlationID{}) {
		g.withoutID--
	} else {
		delete(u.sessions[key], s)
		if len(u.sessions[key]) == 0 {
			delete(u.sessions, key)
		}
	}
	g.members--
	if g.members == 0 {
		delete(targets, dst)
		if len(targets) == 0 {
			delete(u.backends, key.ip)
		}
	}
	for addr, f := range u.flows {
		if f.owner == s || (f.owner == g && g.members == 0) {
			u.closeFlow(addr, f)
		}
	}
}

// Exact correlation takes priority. A different nonzero TCP ID rules out
// that session. Count distinct addresses, not windows or DNS aliases.
func (u *udpRouter) candidates(src netip.AddrPort, id correlationID) []*udpRoute {
	ip := src.Addr().Unmap()
	hasID := id != (correlationID{})
	if hasID {
		matches := u.sessions[sessionKey{ip, id}]
		if len(matches) > 1 {
			return nil
		}
		for s := range matches {
			return []*udpRoute{s}
		}
	}
	var targets []*udpRoute
	for _, g := range u.backends[ip] {
		if !hasID || g.withoutID > 0 {
			targets = append(targets, g)
			if len(targets) > 2 {
				break
			}
		}
	}
	return targets
}

// Without matching IDs only Windows knows which user owns a UDP channel.
// Keep each channel until idle or the last TCP connection leaves the backend.
func (u *udpRouter) mapFlow(src netip.AddrPort, s *udpRoute, socket *net.UDPConn, h udpHello) *udpFlow {
	f := &udpFlow{owner: s, socket: socket, hello: h, last: time.Now()}
	u.flows[src] = f
	s.flows++
	if s.members > 0 {
		f.expiry = time.AfterFunc(u.idle, func() {
			u.mu.Lock()
			defer u.mu.Unlock()
			if u.flows[src] != f {
				return
			}
			if left := u.idle - time.Since(f.last); left > 0 {
				f.expiry.Reset(left)
				return
			}
			u.closeFlow(src, f)
		})
	}
	return f
}

// Call with mu held: a delayed reader must not remove a reused source port.
func (u *udpRouter) closeFlow(addr netip.AddrPort, f *udpFlow) {
	if u.flows[addr] == f {
		delete(u.flows, addr)
		if f.expiry != nil {
			f.expiry.Stop()
		}
		f.owner.flows--
		f.socket.Close()
		f.owner.log.Debug("UDP closed", "udp_source", addr, "target", f.owner.target)
	}
}

func (u *udpRouter) serve() error {
	buf := make([]byte, 65535)
	for {
		n, src, err := u.listener.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		f, err := u.route(src, buf[:n])
		if err != nil {
			slog.Debug("UDP dropped", "source", src, "reason", err)
			continue
		}
		if f == nil { // The comparison owns the SYN until both responses arrive.
			continue
		}
		if _, err = f.socket.Write(buf[:n]); err != nil {
			f.owner.log.Debug("UDP send failed", "error", err)
			u.mu.Lock()
			u.closeFlow(src, f)
			u.mu.Unlock()
		}
	}
}

func (u *udpRouter) route(src netip.AddrPort, p []byte) (*udpFlow, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	// Only the initial MS-RDPEUDP SYN carries routing information. Subsequent
	// datagrams can use RDPEUDP2 and must be passed through unchanged.
	existing := u.flows[src]
	isSyn := len(p) >= 8 && binary.BigEndian.Uint32(p) == 0xffffffff && binary.BigEndian.Uint16(p[6:])&synFlag != 0
	if !isSyn {
		if existing == nil {
			return nil, errors.New("no UDP mapping")
		}
		existing.last = time.Now()
		return existing, nil
	}
	h, err := parseUDPHello(p)
	if err != nil {
		return nil, err
	}
	if h.flags&ackFlag != 0 || len(p) < 1132 {
		return nil, errors.New("invalid UDP SYN")
	}
	if existing != nil {
		if h != existing.hello {
			return nil, errors.New("UDP source already in use")
		}
		existing.last = time.Now()
		return existing, nil
	}
	if u.pending[src] {
		return nil, nil
	}
	targets := u.candidates(src, h.id)
	if len(targets) == 2 && h.version == udpV3 {
		if len(u.pending) >= 8 || targets[0].full() || targets[1].full() {
			return nil, errors.New("UDP comparison limit")
		}
		u.pending[src] = true
		go u.compare(src, targets, append([]byte(nil), p...), h)
		return nil, nil
	}
	if len(targets) != 1 {
		return nil, errors.New("no unique UDP target")
	}
	s := targets[0]
	if s.full() {
		return nil, errors.New("UDP channel limit")
	}
	socket, err := net.DialUDP("udp", nil, s.target)
	if err != nil {
		return nil, err
	}
	f := u.mapFlow(src, s, socket, h)
	s.log.Info("UDP mapped", "udp_source", src, "target", s.target, "exact", s.members == 0)
	go u.reply(src, f)
	return f, nil
}

func (u *udpRouter) reply(src netip.AddrPort, f *udpFlow) {
	defer func() {
		u.mu.Lock()
		u.closeFlow(src, f)
		u.mu.Unlock()
	}()
	buf := make([]byte, 65535)
	first := true
	for {
		n, err := f.socket.Read(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				f.owner.log.Debug("UDP receive failed", "error", err)
			}
			return
		}
		// A closed session may still have a queued reply for a reused port.
		u.mu.Lock()
		if u.flows[src] != f {
			u.mu.Unlock()
			return
		}
		f.last = time.Now()
		_, err = u.listener.WriteToUDPAddrPort(buf[:n], src)
		u.mu.Unlock()
		if err != nil {
			f.owner.log.Debug("UDP reply failed", "error", err)
			return
		}
		if first {
			f.owner.log.Debug("first UDP reply", "udp_source", src)
			first = false
		}
	}
}
