package adguard

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"time"
)

// nodeFailure means the node could not be reached or did not answer 200.
type nodeFailure struct{ msg string }

func (e *nodeFailure) Error() string { return e.msg }

// accountDead means the node answered 407: the credential was refused, which
// is a fact about the account.
type accountDead struct{ status string }

func (e *accountDead) Error() string { return e.status }

// dialNode opens a CONNECT tunnel through the node's TLS port.
func dialNode(a *Account, n Node, target string, timeout time.Duration) (net.Conn, error) {
	return dialProxy(a, net.JoinHostPort(n.Address, "443"), n.SNI, target, timeout)
}

// dialProxy opens a CONNECT tunnel through addr. The returned connection
// reads through a buffered reader, so bytes the node sent after its response
// head are not lost.
func dialProxy(a *Account, addr, sni, target string, timeout time.Duration) (net.Conn, error) {
	raw, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, &nodeFailure{"connect: " + err.Error()}
	}
	// The node certificate is not issued for the SNI front domain.
	conn := tls.Client(raw, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := conn.Handshake(); err != nil {
		raw.Close()
		return nil, &nodeFailure{"tls: " + err.Error()}
	}
	cred := base64.StdEncoding.EncodeToString([]byte(a.User + ":" + a.Secret))
	br := bufio.NewReader(conn)
	_, werr := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		target, target, cred)
	var head bytes.Buffer
	for werr == nil && !bytes.HasSuffix(head.Bytes(), []byte("\r\n\r\n")) {
		b, rerr := br.ReadByte()
		if rerr != nil {
			werr = rerr
			break
		}
		head.WriteByte(b)
	}
	if werr != nil {
		conn.Close()
		if head.Len() == 0 {
			return nil, &nodeFailure{"connect: " + werr.Error()}
		}
		return nil, &nodeFailure{"closed during CONNECT"}
	}
	line, _, _ := bytes.Cut(head.Bytes(), []byte("\r\n"))
	if bytes.Contains(line, []byte(" 200 ")) {
		// The handshake deadline must not follow the data.
		_ = conn.SetDeadline(time.Time{})
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	conn.Close()
	status := string(line)
	if bytes.Contains(line, []byte(" 407 ")) {
		return nil, &accountDead{status}
	}
	return nil, &nodeFailure{status}
}
