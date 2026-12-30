package main

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"time"
)

const (
	synFlag  = 0x0001
	ackFlag  = 0x0004
	corrFlag = 0x0800
	exFlag   = 0x1000
	udpV3    = 0x0101
)

type udpHello struct {
	flags         uint16
	sequence, ack uint32
	version       uint16
	id            correlationID
}

// MS-RDPEUDP 3.1.5.1.1 and 3.1.5.1.3. SYNEX follows the optional
// 32-byte correlation block. Only Windows can validate the v3 cookieHash.
func parseUDPHello(p []byte) (udpHello, error) {
	var h udpHello
	if len(p) < 16 || len(p) > 1232 {
		return h, errors.New("invalid UDP handshake size")
	}
	h.flags = binary.BigEndian.Uint16(p[6:])
	if h.flags&synFlag == 0 {
		return h, errors.New("missing SYN flag")
	}
	h.ack = binary.BigEndian.Uint32(p)
	h.sequence = binary.BigEndian.Uint32(p[8:])
	tail := p[16:]
	if h.flags&corrFlag != 0 {
		if len(tail) < 32 {
			return h, errors.New("short correlation block")
		}
		copy(h.id[:], tail[:16])
		tail = tail[32:]
	}
	h.version = 1
	if h.flags&exFlag != 0 {
		if len(tail) < 4 {
			return h, errors.New("short UDP version block")
		}
		if binary.BigEndian.Uint16(tail)&1 != 0 {
			h.version = binary.BigEndian.Uint16(tail[2:])
		}
	}
	return h, nil
}

type candidateReply struct {
	route       *udpRoute
	socket      *net.UDPConn
	data        []byte
	version     uint16
	readTimeout bool
	err         error
}

func readCandidate(s *udpRoute, syn []byte, seq uint32, deadline time.Time) (r candidateReply) {
	r.route = s
	c, err := net.DialUDP("udp", nil, s.target)
	if err != nil {
		r.err = err
		return
	}
	r.socket = c
	if r.err = c.SetDeadline(deadline); r.err != nil {
		return
	}
	if _, r.err = c.Write(syn); r.err != nil {
		return
	}
	buf := make([]byte, 1233)
	n, err := c.Read(buf)
	if err != nil {
		r.readTimeout = errors.Is(err, os.ErrDeadlineExceeded)
		r.err = err
		return
	}
	h, err := parseUDPHello(buf[:n])
	if err != nil {
		r.err = err
		return
	}
	if h.flags&ackFlag == 0 || h.ack != seq {
		r.err = errors.New("unexpected SYN+ACK")
		return
	}
	r.version = h.version
	r.data = buf[:n]
	r.err = c.SetDeadline(time.Time{})
	return
}

func (r candidateReply) close() {
	if r.socket != nil {
		r.socket.Close()
	}
}

// Only the initial SYN goes to both endpoints. Wait for both results:
// two v3 replies are ambiguous, even when one server replies much faster.
func (u *udpRouter) compare(src netip.AddrPort, targets []*udpRoute, syn []byte, h udpHello) {
	results := make(chan candidateReply, 2)
	deadline := time.Now().Add(550 * time.Millisecond)
	for _, s := range targets {
		go func() { results <- readCandidate(s, syn, h.sequence, deadline) }()
	}
	winner, other := <-results, <-results
	if other.version == udpV3 {
		winner, other = other, winner
	}
	other.close()
	u.mu.Lock()
	defer u.mu.Unlock()
	defer delete(u.pending, src)
	slog.Debug("UDP comparison", "udp_source", src,
		"target", winner.route.target, "version", winner.version, "error", winner.err,
		"peer", other.route.target, "peer_version", other.version, "peer_error", other.err)
	peerOK := other.readTimeout || (other.err == nil && other.version == 2)
	if winner.err != nil || winner.version != udpV3 || !peerOK {
		winner.close()
		return
	}
	// A disconnected group may have been replaced at the same address while
	// we waited. Never attach its delayed reply to a new TCP connection.
	current := u.candidates(src, h.id)
	s := winner.route
	if len(current) != 2 || !slices.Contains(current, s) || !slices.Contains(current, other.route) || s.full() {
		winner.close()
		return
	}
	f := u.mapFlow(src, s, winner.socket, h)
	if _, err := u.listener.WriteToUDPAddrPort(winner.data, src); err != nil {
		s.log.Debug("UDP reply failed", "error", err)
		u.closeFlow(src, f)
		return
	}
	s.log.Info("UDP mapped", "udp_source", src, "target", s.target, "version", "v3", "peer_timeout", other.readTimeout)
	go u.reply(src, f)
}
