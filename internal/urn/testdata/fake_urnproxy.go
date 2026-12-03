// Command fake_urnproxy is a stand-in adapter for internal/urn tests. It is
// built by TestMain under the name "urnproxy" so the sweep code, which matches
// on argv[0]'s basename, behaves exactly as it does for the real binary.
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

func main() {
	addr := flag.String("addr", "", "listen address")
	provider := flag.String("provider-id", "", "pinned provider")
	country := flag.String("country", "", "country")
	flag.Parse()

	record := map[string]any{
		"pid":          os.Getpid(),
		"argv":         os.Args,
		"addr":         *addr,
		"provider":     *provider,
		"country":      *country,
		"user_auth":    os.Getenv("USER_AUTH"),
		"by_jwt":       os.Getenv("BY_JWT"),
		"password":     os.Getenv("PASSWORD"),
		"extra_target": os.Getenv("FAKE_URN_TARGET"),
	}
	if logPath := os.Getenv("FAKE_URN_LOG"); logPath != "" {
		if f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644); err == nil {
			if raw, err := json.Marshal(record); err == nil {
				_, _ = f.Write(append(raw, '\n'))
			}
			_ = f.Close()
		}
	}
	if delay := os.Getenv("FAKE_URN_DELAY"); delay != "" {
		if seconds, err := strconv.ParseFloat(delay, 64); err == nil {
			time.Sleep(time.Duration(seconds * float64(time.Second)))
		}
	}
	if *provider == "dead-prov" || *provider == "dead-prov-2" || *provider == "dead-prov-3" {
		os.Exit(3)
	}
	if *addr == "" {
		fmt.Fprintln(os.Stderr, "missing --addr")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handle(conn, *provider)
	}
}

func handle(conn net.Conn, provider string) {
	defer conn.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[1] != 1 {
		return
	}
	host, port, ok := readTarget(conn, req[3])
	if !ok {
		return
	}
	if provider == "bad-exit" || provider == "bad-exit-2" || provider == "bad-exit-3" {
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if override := os.Getenv("FAKE_URN_TARGET"); override != "" {
		target = override
	}
	upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(upstream, conn) }()
	go func() { defer wg.Done(); _, _ = io.Copy(conn, upstream) }()
	wg.Wait()
}

func readTarget(conn net.Conn, atyp byte) (string, int, bool) {
	var host string
	switch atyp {
	case 1:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return "", 0, false
		}
		host = net.IP(raw).String()
	case 3:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", 0, false
		}
		name := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return "", 0, false
		}
		host = string(name)
	default:
		return "", 0, false
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", 0, false
	}
	return host, int(binary.BigEndian.Uint16(portBuf)), true
}
