package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	hybrid   = 0x02
	hybridEx = 0x08
	// Advertise extended client data and the graphics pipeline only.
	capabilities = 0x03
)

type correlationID [16]byte
type negotiation struct {
	protocols uint32
	cookie    string
	id        correlationID
}

// An X.224 connection TPDU has a single-byte length indicator.
func readX224(r io.Reader, code byte) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if hdr[0] != 3 || hdr[1] != 0 || n < 11 || n != int(hdr[4])+5 {
		return nil, errors.New("invalid TPKT or X.224 size")
	}
	p := make([]byte, n)
	copy(p, hdr[:])
	if _, err := io.ReadFull(r, p[5:]); err != nil {
		return nil, err
	}
	if p[5] != code || p[10] != 0 {
		return nil, errors.New("unexpected X.224 TPDU")
	}
	return p, nil
}

func parseRequest(p []byte) (negotiation, error) {
	var req negotiation
	body := p[11:]
	if bytes.HasPrefix(body, []byte("Cookie:")) {
		line, rest, ok := bytes.Cut(body, []byte("\r\n"))
		if !ok {
			return req, errors.New("invalid cookie")
		}
		req.cookie = string(line)
		body = rest
	}
	if len(body) < 8 || body[0] != 1 || binary.LittleEndian.Uint16(body[2:]) != 8 {
		return req, errors.New("missing RDP negotiation request")
	}
	req.protocols = binary.LittleEndian.Uint32(body[4:])
	if body[1]&0x08 != 0 {
		if len(body) != 44 || !bytes.Equal(body[8:12], []byte{6, 0, 36, 0}) {
			return req, errors.New("invalid correlation info")
		}
		copy(req.id[:], body[12:28])
	} else if len(body) != 8 {
		return req, errors.New("unexpected negotiation data")
	}
	return req, nil
}

func chooseNLA(offered uint32) (uint32, error) {
	switch {
	case offered&hybridEx != 0:
		return hybridEx, nil
	case offered&hybrid != 0:
		return hybrid, nil
	default:
		return 0, errors.New("NLA not offered")
	}
}

func confirm(request []byte, selected uint32) []byte {
	// Echo the client's source reference as our destination reference.
	p := []byte{3, 0, 0, 19, 14, 0xd0, request[8], request[9], 0, 1, 0, 2, capabilities, 8, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(p[15:], selected)
	return p
}

func checkConfirm(p []byte, selected uint32) error {
	if len(p) != 19 || binary.LittleEndian.Uint16(p[13:]) != 8 {
		return errors.New("invalid negotiation response")
	}
	value := binary.LittleEndian.Uint32(p[15:])
	if p[11] == 3 {
		return fmt.Errorf("backend rejected negotiation: %#x", value)
	}
	if p[11] != 2 || value != selected || p[12]&capabilities != capabilities {
		return fmt.Errorf("incompatible negotiation: expected protocol=%#x flags=%#x, received protocol=%#x flags=%#x", selected, capabilities, value, p[12])
	}
	return nil
}

// Let crypto/tls parse fragmented records. It must never send its own TLS
// alerts to the client. The real TLS endpoint is the selected Windows host.
type helloReader struct {
	net.Conn
	input io.Reader
}

func (r helloReader) Read(b []byte) (int, error)  { return r.input.Read(b) }
func (r helloReader) Write(b []byte) (int, error) { return len(b), nil }

func readHello(c net.Conn) (string, []byte, error) {
	var captured bytes.Buffer
	var name string
	stop := errors.New("ClientHello captured")
	reader := helloReader{c, io.TeeReader(io.LimitReader(c, 128<<10), &captured)}
	parser := tls.Server(reader, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		name = strings.ToLower(info.ServerName)
		return nil, stop
	}})
	if err := parser.Handshake(); !errors.Is(err, stop) {
		return "", nil, fmt.Errorf("invalid ClientHello: %w", err)
	}
	if name == "" || net.ParseIP(name) != nil {
		return "", nil, errors.New("missing DNS name in SNI")
	}
	return name, captured.Bytes(), nil
}

type clientRandom [32]byte

// crypto/tls already validated the ClientHello. Its random follows the
// 4-byte handshake header and 2-byte version, which may span TLS records.
func helloRandom(records []byte) (clientRandom, error) {
	var prefix [4 + 2 + 32]byte
	filled := 0
	for len(records) >= 5 {
		size := int(binary.BigEndian.Uint16(records[3:5]))
		records = records[5:]
		if size > len(records) {
			break
		}
		filled += copy(prefix[filled:], records[:size])
		if filled == len(prefix) {
			return clientRandom(prefix[6:]), nil
		}
		records = records[size:]
	}
	return clientRandom{}, errors.New("incomplete ClientHello random")
}
