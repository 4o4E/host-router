package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type server struct {
	cfg          atomic.Pointer[config]
	level        slog.LevelVar
	next         atomic.Uint64
	udp          *udpRouter
	activeHellos sync.Map // active TLS randoms or pending SMB requests
}

func main() {
	path := flag.String("config", "config.yaml", "YAML configuration")
	s := new(server)
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: &s.level})))
	if err := s.run(*path); err != nil {
		slog.Error("router stopped", "error", err)
		os.Exit(1)
	}
}

func (s *server) run(path string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	// Bind all configured sockets before accepting any connections.
	var rdp, smb net.Listener
	if cfg.RDP != nil {
		rdp, err = net.Listen("tcp", cfg.RDP.Listen)
		if err != nil {
			return fmt.Errorf("rdp: %w", err)
		}
		defer rdp.Close()
		udp, err := net.ListenUDP("udp", (*net.UDPAddr)(rdp.Addr().(*net.TCPAddr)))
		if err != nil {
			return fmt.Errorf("rdp: %w", err)
		}
		defer udp.Close()
		s.udp = newUDPRouter(udp)
	}
	if cfg.SMB != nil {
		smb, err = net.Listen("tcp", cfg.SMB.Listen)
		if err != nil {
			return fmt.Errorf("smb: %w", err)
		}
		defer smb.Close()
	}
	s.apply(cfg)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	done := make(chan error, 3)
	if rdp != nil {
		go func() { done <- s.serveTCP(rdp, rdpProtocol) }()
		go func() { done <- s.udp.serve() }()
	}
	if smb != nil {
		go func() { done <- s.serveTCP(smb, smbProtocol) }()
	}
	for {
		select {
		case err := <-done:
			return err
		case <-hup:
			if err := s.reload(path); err != nil {
				slog.Error("reload rejected", "error", err)
			}
		}
	}
}

type protocol string

const (
	rdpProtocol protocol = "rdp"
	smbProtocol protocol = "smb"
)

func (s *server) serveTCP(l net.Listener, proto protocol) error {
	pending := make(chan struct{}, 128)
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		log := slog.With("service", proto, "conn", s.next.Add(1), "source", c.RemoteAddr())
		select {
		case pending <- struct{}{}:
			go func() {
				defer c.Close()
				start := time.Now()
				link, err := s.connect(c, log, proto)
				<-pending
				if err != nil {
					log.Info("rejected", "error", err)
					return
				}
				dst, key := link.backend, link.key
				defer dst.Close()
				if proto == rdpProtocol {
					defer s.activeHellos.Delete(link.random)
					route := &udpRoute{target: (*net.UDPAddr)(dst.RemoteAddr().(*net.TCPAddr)), log: log}
					s.udp.register(key, route)
					defer s.udp.remove(key, route)
				}
				up, down, err := relay(c.(*net.TCPConn), dst)
				log.Info("closed", "duration", time.Since(start), "sent", up, "received", down, "error", err)
			}()
		default:
			log.Info("handshake limit reached")
			c.Close()
		}
	}
}

type tunnel struct {
	backend *net.TCPConn
	key     sessionKey
	random  clientRandom
}

func (s *server) connect(c net.Conn, log *slog.Logger, proto protocol) (*tunnel, error) {
	deadline := time.Now().Add(10 * time.Second)
	if err := c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if proto == smbProtocol {
		return s.connectSMB(c, log, deadline)
	}
	raw, err := readX224(c, 0xe0)
	if err != nil {
		return nil, fmt.Errorf("client X.224: %w", err)
	}
	req, err := parseRequest(raw)
	if err != nil {
		return nil, err
	}
	selected, err := chooseNLA(req.protocols)
	log.Debug("negotiation", "cookie", req.cookie, "offered", req.protocols, "selected", selected, "flags", capabilities, "correlation", fmt.Sprintf("%x", req.id))
	if err != nil {
		return nil, err
	}
	if _, err = c.Write(confirm(raw, selected)); err != nil {
		return nil, err
	}
	name, hello, err := readHello(c)
	if err != nil {
		return nil, err
	}
	target, ok := s.cfg.Load().RDP.lookup(name)
	if !ok {
		return nil, fmt.Errorf("unknown SNI %q", name)
	}
	random, err := helloRandom(hello)
	if err != nil {
		return nil, err
	}
	// A NAT or another router can send this same ClientHello back with
	// different socket addresses. Claim it before opening the next connection.
	if _, active := s.activeHellos.LoadOrStore(random, struct{}{}); active {
		return nil, fmt.Errorf("forwarding loop detected: name=%s target=%s", name, target)
	}
	dst, err := dialBackend(c, target, deadline, raw, hello, selected, log)
	if err != nil {
		s.activeHellos.Delete(random)
		return nil, fmt.Errorf("backend %s (%s): %w", name, target, err)
	}
	key := sessionKey{c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap(), req.id}
	log.Info("forwarding", "name", name, "target", dst.RemoteAddr(), "protocol", selected, "has_correlation", req.id != (correlationID{}))
	return &tunnel{backend: dst, key: key, random: random}, nil
}

func dialBackend(c net.Conn, target string, deadline time.Time, raw, hello []byte, selected uint32, log *slog.Logger) (*net.TCPConn, error) {
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, err
	}
	dst := conn.(*net.TCPConn)
	if err = negotiateBackend(dst, deadline, raw, hello, selected, log); err != nil {
		dst.Close()
		return nil, err
	}
	if err = c.SetDeadline(time.Time{}); err != nil {
		dst.Close()
		return nil, err
	}
	return dst, nil
}

func negotiateBackend(dst net.Conn, deadline time.Time, raw, hello []byte, selected uint32, log *slog.Logger) error {
	if err := dst.SetDeadline(deadline); err != nil {
		return err
	}
	// Windows echoes the original capability set later inside TLS.
	if _, err := dst.Write(raw); err != nil {
		return err
	}
	reply, err := readX224(dst, 0xd0)
	if err != nil {
		return err
	}
	log.Debug("backend negotiation", "response", fmt.Sprintf("%x", reply))
	if err = checkConfirm(reply, selected); err != nil {
		return err
	}
	if _, err = dst.Write(hello); err != nil {
		return err
	}
	return dst.SetDeadline(time.Time{})
}

func relay(client, backend *net.TCPConn) (int64, int64, error) {
	type result struct {
		n   int64
		err error
	}
	copyHalf := func(to, from *net.TCPConn) result {
		n, err := io.Copy(to, from)
		if err == nil {
			err = to.CloseWrite()
		}
		if err != nil {
			to.Close()
			from.Close()
		}
		return result{n, err}
	}
	done := make(chan result, 1)
	go func() { done <- copyHalf(backend, client) }()
	down := copyHalf(client, backend)
	up := <-done
	return up.n, down.n, errors.Join(up.err, down.err)
}
