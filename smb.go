package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"
	"unicode/utf16"
)

// Direct TCP frames have a zero byte followed by a 24-bit big-endian length.
// Keep the original request intact for SMB 3.1.1 preauthentication integrity.
func readSMB(r io.Reader) ([]byte, string, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, "", err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size < 100 || size > 65536 {
		return nil, "", fmt.Errorf("invalid SMB negotiate length %d", size)
	}
	frame := make([]byte, 4+size)
	copy(frame, header[:])
	if _, err := io.ReadFull(r, frame[4:]); err != nil {
		return nil, "", err
	}
	name, err := smbNetName(frame[4:])
	return frame, name, err
}

func smbNetName(p []byte) (string, error) {
	le := binary.LittleEndian
	// SMB2 header (64 bytes), followed by the fixed NEGOTIATE fields (36 bytes).
	if len(p) < 100 || string(p[:4]) != "\xfeSMB" || le.Uint16(p[4:]) != 64 || le.Uint16(p[12:]) != 0 || le.Uint32(p[16:])&1 != 0 || le.Uint32(p[20:]) != 0 || le.Uint16(p[64:]) != 36 {
		return "", errors.New("expected SMB2 NEGOTIATE request")
	}
	end := 100 + 2*int(le.Uint16(p[66:]))
	offset := int(le.Uint32(p[92:]))
	count := le.Uint16(p[96:])
	if offset < end || offset > len(p) || offset%8 != 0 || count == 0 {
		return "", errors.New("missing or invalid SMB negotiate contexts")
	}
	offered := false
	for i := 100; i < end; i += 2 {
		if le.Uint16(p[i:]) == 0x0311 {
			offered = true
			break
		}
	}
	if !offered {
		return "", errors.New("SMB 3.1.1 not offered")
	}
	var name string
	for range count {
		if offset+8 > len(p) {
			return "", io.ErrUnexpectedEOF
		}
		kind := le.Uint16(p[offset:])
		size := int(le.Uint16(p[offset+2:]))
		offset += 8
		if offset+size > len(p) {
			return "", io.ErrUnexpectedEOF
		}
		if kind == 5 {
			if name != "" || size == 0 || size%2 != 0 {
				return "", errors.New("invalid or duplicate SMB NetName")
			}
			units := make([]uint16, size/2)
			for i := range units {
				units[i] = le.Uint16(p[offset+2*i:])
			}
			name = strings.ToLower(string(utf16.Decode(units)))
			if strings.ContainsAny(name, "\x00\ufffd") || net.ParseIP(name) != nil {
				return "", errors.New("invalid SMB NetName")
			}
		}
		offset = (offset + size + 7) &^ 7
	}
	if name == "" {
		return "", errors.New("missing SMB NetName")
	}
	return name, nil
}

func (s *server) connectSMB(c net.Conn, log *slog.Logger, deadline time.Time) (*tunnel, error) {
	frame, name, err := readSMB(c)
	if err != nil {
		return nil, err
	}
	target, ok := s.cfg.Load().Routes[name]
	if !ok {
		return nil, fmt.Errorf("unknown SMB NetName %q", name)
	}
	// A loop repeats the same negotiation, including its preauthentication salt.
	// Release the guard on the first reply so later channels may reuse the request.
	key := string(frame)
	if _, active := s.activeHellos.LoadOrStore(key, struct{}{}); active {
		return nil, errors.New("duplicate pending SMB negotiation or forwarding loop")
	}
	defer s.activeHellos.Delete(key)
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, err
	}
	dst := conn.(*net.TCPConn)
	if err = forwardSMB(c, dst, frame, deadline); err != nil {
		dst.Close()
		return nil, fmt.Errorf("SMB backend %s (%s): %w", name, target, err)
	}
	log.Info("SMB forwarding", "name", name, "target", dst.RemoteAddr())
	return &tunnel{backend: dst}, nil
}

func forwardSMB(c, dst net.Conn, frame []byte, deadline time.Time) error {
	if err := dst.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := dst.Write(frame); err != nil {
		return err
	}
	var header [4]byte
	if _, err := io.ReadFull(dst, header[:]); err != nil {
		return err
	}
	if _, err := c.Write(header[:]); err != nil {
		return err
	}
	if err := dst.SetDeadline(time.Time{}); err != nil {
		return err
	}
	return c.SetDeadline(time.Time{})
}
