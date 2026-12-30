package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
)

type sessionKey struct {
	ip netip.Addr
	id correlationID
}

type session struct {
	target *net.UDPAddr
	log    *slog.Logger
	flows  int
}

type udpFlow struct {
	owner  *session
	socket *net.UDPConn
}

type udpRouter struct {
	listener *net.UDPConn
	mu       sync.Mutex
	sessions map[sessionKey]map[*session]struct{}
	flows    map[netip.AddrPort]*udpFlow
}

func newUDPRouter(listener *net.UDPConn) *udpRouter {
	return &udpRouter{listener: listener, sessions: make(map[sessionKey]map[*session]struct{}), flows: make(map[netip.AddrPort]*udpFlow)}
}

func (u *udpRouter) register(key sessionKey, s *session) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.sessions[key] == nil {
		u.sessions[key] = make(map[*session]struct{})
	}
	u.sessions[key][s] = struct{}{}
}

func (u *udpRouter) remove(key sessionKey, s *session) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.sessions[key], s)
	if len(u.sessions[key]) == 0 {
		delete(u.sessions, key)
	}
	for addr, f := range u.flows {
		if f.owner == s {
			u.closeFlow(addr, f)
		}
	}
}

// Call with mu held: a delayed reader must not remove a reused source port.
func (u *udpRouter) closeFlow(addr netip.AddrPort, f *udpFlow) {
	if u.flows[addr] == f {
		delete(u.flows, addr)
		f.owner.flows--
		f.socket.Close()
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
	isSyn := len(p) >= 8 && binary.BigEndian.Uint32(p) == 0xffffffff && binary.BigEndian.Uint16(p[6:])&1 != 0
	if !isSyn {
		if existing == nil {
			return nil, errors.New("no UDP mapping")
		}
		return existing, nil
	}
	// 8-byte FEC header, 8-byte SYN data, then 32-byte correlation payload.
	if len(p) < 48 || binary.BigEndian.Uint16(p[6:])&0x0800 == 0 {
		return nil, errors.New("SYN missing correlation ID")
	}
	key := sessionKey{src.Addr().Unmap(), correlationID(p[16:32])}
	group := u.sessions[key]
	if len(group) != 1 {
		return nil, fmt.Errorf("correlation %x matches %d TCP sessions", key.id, len(group))
	}
	var s *session
	for s = range group {
		break
	}
	if existing != nil {
		if existing.owner != s {
			return nil, errors.New("UDP source already in use")
		}
		return existing, nil
	}
	// Bound sockets per TCP session while allowing multiple UDP channels.
	if s.flows >= 8 {
		return nil, errors.New("UDP channel limit")
	}
	socket, err := net.DialUDP("udp", nil, s.target)
	if err != nil {
		return nil, err
	}
	f := &udpFlow{s, socket}
	u.flows[src] = f
	s.flows++
	s.log.Info("UDP mapped", "udp_source", src, "target", s.target)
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
