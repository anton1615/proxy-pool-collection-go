package foxyclient

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	socksVersion            = 0x05
	socksCmdConnect         = 0x01
	socksAtypIPv4           = 0x01
	socksAtypDomain         = 0x03
	socksAtypIPv6           = 0x04
	socksAuthNoAuth         = 0x00
	socksAuthNoAcceptable   = 0xFF
	socksRepSucceeded       = 0x00
	socksRepGeneralFailure  = 0x01
	socksRepCmdNotSupported = 0x07
	socksRepAtypNotSupport  = 0x08
)

// socksPool is the subset of sessionPool that the SOCKS front needs; tests
// substitute a fake.
type socksPool interface {
	OpenStream(host string, port int, affinityKey string) (tunnelStream, error)
}

type socksServer struct {
	listener    net.Listener
	pool        socksPool
	idleTimeout time.Duration
	semaphore   chan struct{}
	done        chan struct{}
	closeOnce   bool
	logger      *log.Logger
}

func newSocksServer(listenAddr string, pool socksPool, maxConns int, idleTimeout time.Duration, logger *log.Logger) (*socksServer, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	s := &socksServer{listener: ln, pool: pool, idleTimeout: idleTimeout, done: make(chan struct{}), logger: logger}
	if maxConns > 0 {
		s.semaphore = make(chan struct{}, maxConns)
	}
	return s, nil
}

func (s *socksServer) addr() net.Addr { return s.listener.Addr() }

func (s *socksServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			if isTimeout(err) {
				continue
			}
			return
		}
		go func(c net.Conn) {
			if s.semaphore != nil {
				s.semaphore <- struct{}{}
				defer func() { <-s.semaphore }()
			}
			s.handle(c)
		}(conn)
	}
}

func (s *socksServer) close() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	_ = s.listener.Close()
}

func (s *socksServer) handle(conn net.Conn) {
	defer conn.Close()
	peer := conn.RemoteAddr()
	if err := s.negotiateAndServe(conn, peer); err != nil {
		if s.logger != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
			s.logger.Printf("socks client %s: %v", peer, err)
		}
	}
}

func (s *socksServer) negotiateAndServe(conn net.Conn, peer net.Addr) error {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return err
	}
	if head[0] != socksVersion {
		return fmt.Errorf("unsupported SOCKS version %d", head[0])
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	method := byte(socksAuthNoAcceptable)
	for _, m := range methods {
		if m == socksAuthNoAuth {
			method = socksAuthNoAuth
			break
		}
	}
	if _, err := conn.Write([]byte{socksVersion, method}); err != nil {
		return err
	}
	if method == socksAuthNoAcceptable {
		return errors.New("client did not offer a supported SOCKS auth method")
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return err
	}
	if req[0] != socksVersion {
		_ = s.reply(conn, socksRepGeneralFailure, nil)
		return fmt.Errorf("unsupported SOCKS version %d", req[0])
	}
	if req[1] != socksCmdConnect {
		_ = s.reply(conn, socksRepCmdNotSupported, nil)
		return nil
	}

	var targetHost string
	switch req[3] {
	case socksAtypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return err
		}
		targetHost = net.IP(b[:]).String()
	case socksAtypDomain:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return err
		}
		name := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return err
		}
		targetHost = strings.ToValidUTF8(string(name), "\uFFFD")
	case socksAtypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return err
		}
		targetHost = net.IP(b[:]).String()
	default:
		_ = s.reply(conn, socksRepAtypNotSupport, nil)
		return nil
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return err
	}
	targetPort := int(binary.BigEndian.Uint16(portBytes[:]))

	affinity := ""
	if peer != nil {
		host, _, _ := net.SplitHostPort(peer.String())
		affinity = host
	}
	upstream, err := s.pool.OpenStream(targetHost, targetPort, affinity)
	if err != nil {
		if s.logger != nil {
			s.logger.Printf("failed to open upstream tunnel to %s:%d: %v", targetHost, targetPort, err)
		}
		_ = s.reply(conn, socksRepGeneralFailure, nil)
		return nil
	}
	if err := s.reply(conn, socksRepSucceeded, conn.LocalAddr()); err != nil {
		upstream.Close()
		return err
	}
	relayBidirectional(conn, upstream, s.idleTimeout)
	return nil
}

// reply writes a SOCKS5 reply with the bound address. Failure replies use
// 0.0.0.0:0 exactly like the Python client.
func (s *socksServer) reply(conn net.Conn, rep byte, localAddr net.Addr) error {
	host := "0.0.0.0"
	port := 0
	if localAddr != nil {
		if h, p, err := net.SplitHostPort(localAddr.String()); err == nil {
			host = h
			port, _ = strconv.Atoi(p)
		}
	}
	out := []byte{socksVersion, rep, 0x00}
	ip := net.ParseIP(host)
	switch {
	case ip != nil && ip.To4() == nil:
		out = append(out, socksAtypIPv6)
		out = append(out, ip.To16()...)
	case ip != nil:
		out = append(out, socksAtypIPv4)
		out = append(out, ip.To4()...)
	default:
		out = append(out, socksAtypIPv4)
		out = append(out, 0, 0, 0, 0)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	out = append(out, pb[:]...)
	_, err := conn.Write(out)
	return err
}
