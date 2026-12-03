// Package mockfoxy is the parity harness's fake foxyvpn backend: a SOCKS5
// listener that dials targets directly and writes the worker status file.
package mockfoxy

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// Run serves SOCKS5 on listen until the listener closes.
func Run(listen, statusFile string) error {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	writeStatus(statusFile)
	for {
		c, err := ln.Accept()
		if err != nil {
			return nil
		}
		go serve(c)
	}
}

func writeStatus(path string) {
	if path == "" {
		return
	}
	data, _ := json.Marshal(map[string]any{"updated_at": time.Now().UTC().Format(time.RFC3339Nano),
		"pid": os.Getpid(), "accepting": true, "reason": "mock",
		"proxy_pass_expires_at": nil, "seconds_until_expiry": nil})
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

var copyBuf = sync.Pool{New: func() any { b := make([]byte, 64*1024); return &b }}

func serve(c net.Conn) {
	defer c.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[1] != 1 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	case 3:
		n := make([]byte, 1)
		io.ReadFull(c, n)
		b := make([]byte, int(n[0]))
		io.ReadFull(c, b)
		host = string(b)
	case 4:
		b := make([]byte, 16)
		io.ReadFull(c, b)
		host = net.IP(b).String()
	default:
		return
	}
	p := make([]byte, 2)
	io.ReadFull(c, p)
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p)))), 10*time.Second)
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		bp := copyBuf.Get().(*[]byte)
		io.CopyBuffer(dst, src, *bp)
		copyBuf.Put(bp)
		done <- struct{}{}
	}
	go cp(up, c)
	go cp(c, up)
	<-done
}
