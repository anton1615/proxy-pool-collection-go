package adguard

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const front = "front.example"

// ---------------------------------------------------------------- helpers

// freeBlock answers the first of n TCP ports that all bind on loopback now.
func freeBlock(t *testing.T, n int) int {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		base := 41000 + int(time.Now().UnixNano()%8000)
		var lns []net.Listener
		ok := true
		for i := 0; i < n; i++ {
			ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(base+i)))
			if err != nil {
				ok = false
				break
			}
			lns = append(lns, ln)
		}
		for _, ln := range lns {
			_ = ln.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free port block")
	return 0
}

func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"},
		DNSNames: []string{front}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// fakeNode answers CONNECT like an AdGuard node: 407 for a dead user, 200 and
// an echo for the rest. It records "user|sni|target" for every CONNECT.
type fakeNode struct {
	addr string
	mu   sync.Mutex
	seen []string
}

func newFakeNode(t *testing.T, dead map[string]bool) *fakeNode {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}})
	if err != nil {
		t.Fatal(err)
	}
	n := &fakeNode{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go n.serve(c, dead)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return n
}

func (n *fakeNode) serve(c net.Conn, dead map[string]bool) {
	defer c.Close()
	br := bufio.NewReader(c)
	var head []byte
	for !bytes.Contains(head, []byte("\r\n\r\n")) {
		chunk := make([]byte, 4096)
		k, err := br.Read(chunk)
		head = append(head, chunk[:k]...)
		if err != nil {
			return
		}
	}
	lines := strings.Split(string(head), "\r\n")
	target := strings.TrimSuffix(strings.TrimPrefix(lines[0], "CONNECT "), " HTTP/1.1")
	var user string
	for _, line := range lines[1:] {
		if cred, ok := strings.CutPrefix(line, "Proxy-Authorization: Basic "); ok {
			raw, _ := base64.StdEncoding.DecodeString(cred)
			user, _, _ = strings.Cut(string(raw), ":")
		}
	}
	n.mu.Lock()
	sni := c.(*tls.Conn).ConnectionState().ServerName // the head is in: the handshake is done
	n.seen = append(n.seen, user+"|"+sni+"|"+target)
	n.mu.Unlock()
	if dead[user] {
		_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
		return
	}
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	buf := make([]byte, 65536)
	for {
		k, err := br.Read(buf)
		if k > 0 {
			if _, werr := c.Write(buf[:k]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (n *fakeNode) lines() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string{}, n.seen...)
}

// closedNode accepts and drops every connection: the TLS handshake fails.
func closedNode(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func row(email, user string, quota any, node string) string {
	b, _ := json.Marshal(map[string]any{"email": email, "proxy_user": user, "proxy_pass": "secret-" + user,
		"quota_gb": quota, "node": map[string]string{"address": node, "sni": front}})
	return string(b)
}

type setup struct {
	rows  []string          // ledger lines
	route map[string]string // node address -> where its fake listens
	extra []string          // node table addresses beyond the ledger's nodes
	idle  time.Duration     // IdleTTL
}

// testPool answers a pool on loopback whose nodes are the fake listeners.
func testPool(t *testing.T, s setup) *Pool {
	t.Helper()
	dir := t.TempDir()
	ledger := filepath.Join(dir, "accounts.jsonl")
	if err := os.WriteFile(ledger, []byte(strings.Join(s.rows, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := freeBlock(t, 8)
	opt := Options{StatePath: filepath.Join(dir, "state.json"), Ledger: ledger,
		BindHost: "127.0.0.1", PublicHost: "tail.example", APIPort: base, FrontBase: base + 1,
		QuotaSoft: 0.92, Poll: time.Hour, Idle: 20 * time.Second, NodeTimeout: 2 * time.Second,
		MeterFlush: 128, IdleTTL: s.idle}
	if len(s.extra) > 0 {
		opt.NodeTable = filepath.Join(dir, "nodes.txt")
		var table strings.Builder
		for _, addr := range s.extra {
			fmt.Fprintf(&table, "%s|%s\n", addr, front)
		}
		if err := os.WriteFile(opt.NodeTable, []byte(table.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	opt.Dial = func(a *Account, n Node, target string) (net.Conn, error) {
		return dialProxy(a, s.route[n.Address], n.SNI, target, 2*time.Second)
	}
	p := New(opt)
	p.Refresh(true)
	return p
}

func register(t *testing.T, p *Pool, uid string) int {
	t.Helper()
	body, code := p.Register(uid)
	if code != 200 {
		t.Fatalf("register %s: code %d body %v", uid, code, body)
	}
	return portOf(p, uid)
}

func portOf(p *Pool, uid string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.clients[uid].Port
}

// useNode pins the node a client dials, where the pool would pick at random.
func useNode(p *Pool, uid, address string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clients[uid].Node = &Node{Address: address, SNI: front}
}

func clientJSON(t *testing.T, p *Pool, uid string) map[string]any {
	t.Helper()
	p.mu.Lock()
	raw, err := json.Marshal(p.clientJSONLocked(uid, nil))
	p.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// socksOpen answers a tunnel through the relay port after the SOCKS5 CONNECT
// for target, with reply code 0. A refused CONNECT answers its code and nil.
func socksOpen(t *testing.T, port int, target string) (net.Conn, byte) {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(c, greeting); err != nil || greeting[0] != 5 {
		t.Fatalf("greeting % x err %v", greeting, err)
	}
	host, portText, _ := strings.Cut(target, ":")
	dport, _ := strconv.Atoi(portText)
	req := binary.BigEndian.AppendUint16(append([]byte{5, 1, 0, 3, byte(len(host))}, host...), uint16(dport))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("reply % x err %v", reply, err)
	}
	if reply[1] != 0 {
		c.Close()
		return nil, reply[1]
	}
	return c, 0
}

// socksCall sends payload through a fresh tunnel and answers the SOCKS reply
// code (0 = success) and the echo.
func socksCall(t *testing.T, port int, target string, payload []byte) (byte, []byte) {
	t.Helper()
	c, code := socksOpen(t, port, target)
	if c == nil {
		return code, nil
	}
	defer c.Close()
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("echo: %v", err)
	}
	return 0, got
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func acctState(p *Pool, email string) (string, int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.accounts[email]
	if a == nil {
		return "", -1
	}
	return a.State, a.Used
}

// ---------------------------------------------------------------- unit

func TestParseLedgerSkipsBadLines(t *testing.T) {
	text := strings.Join([]string{
		row("a@x.io", "ua", 4, "n1"),
		`not json`,
		``,
		`{"email": "b@x.io", "proxy_user": "u", "proxy_pass": "p", "node": {"address": "n1", "sni": "s"}}`,
		row("c@x.io", "uc", 0, "n1"),
		row("d@x.io", "ud", "3", "n1"),
	}, "\n")
	rows, skipped := parseLedger([]byte(text))
	if len(rows) != 2 || rows[0].Email != "a@x.io" || rows[1].Email != "d@x.io" {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[0].Cap != 4*bytesPerGB || rows[1].Cap != 3*bytesPerGB {
		t.Fatalf("caps = %d %d", rows[0].Cap, rows[1].Cap)
	}
	var got []string
	for _, s := range skipped {
		got = append(got, fmt.Sprintf("%d:%s", s.Line, s.Reason))
	}
	if want := "2:not json 4:missing quota 5:no quota left"; strings.Join(got, " ") != want {
		t.Fatalf("skipped = %q, want %q", strings.Join(got, " "), want)
	}
}

func TestMaskEmailAndGB(t *testing.T) {
	for email, want := range map[string]string{
		"someone@example.com": "so***@example.com",
		"a@b.c":               "a***@b.c",
		"@b.c":                "*****@b.c",
		"nodomain":            "no***",
		"":                    "",
	} {
		if got := maskEmail(email); got != want {
			t.Errorf("maskEmail(%q) = %q, want %q", email, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0.0", 4 * bytesPerGB: "4.0", 3983580815: "3.71"} {
		raw, _ := json.Marshal(gb(n))
		if string(raw) != want {
			t.Errorf("gb(%d) = %s, want %s", n, raw, want)
		}
	}
}

func TestMonthRollResetsAllowance(t *testing.T) {
	p := testPool(t, setup{rows: []string{row("one@x.io", "u1", 4, "good")}, extra: []string{"other"}})
	p.mu.Lock()
	p.month = "2000-01"
	p.accounts["one@x.io"].Used = 500
	p.mu.Unlock()
	if !p.rollMonth() {
		t.Fatal("roll_month answered false for a new month")
	}
	if state, used := acctState(p, "one@x.io"); state != "free" || used != 0 {
		t.Fatalf("after roll: state %s used %d", state, used)
	}
	if p.month != monthKey() || p.rollMonth() {
		t.Fatalf("second roll in the same month answered true (month %s)", p.month)
	}
}

func TestRefreshKeepsBoundAccountDroppedFromLedger(t *testing.T) {
	p := testPool(t, setup{rows: []string{row("one@x.io", "u1", 4, "good")}, extra: []string{"other"}})
	register(t, p, "a")
	if err := os.WriteFile(p.opt.Ledger, []byte(row("two@x.io", "u2", 4, "good")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p.Refresh(false)
	p.mu.Lock()
	defer p.mu.Unlock()
	old := p.accounts["one@x.io"]
	if old == nil || !old.Stale || old.State != "bound" || old.BoundUID != "a" || old.User != "u1" {
		t.Fatalf("dropped bound account = %+v", old)
	}
	if len(p.nodes) != 2 {
		t.Fatalf("nodes = %d", len(p.nodes))
	}
}

func TestStateFileRoundTrips(t *testing.T) {
	p := testPool(t, setup{rows: []string{row("one@x.io", "u1", 4, "good"), row("two@x.io", "u2", 4, "other")}})
	register(t, p, "a")
	info, err := os.Stat(p.opt.StatePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode: %v %v", info, err)
	}
	raw, _ := os.ReadFile(p.opt.StatePath)
	// Python's json.dump(indent=1, sort_keys=True): one space, sorted keys.
	if !bytes.HasPrefix(raw, []byte("{\n \"accounts\": {\n")) || !bytes.Contains(raw, []byte("\n \"next_port\": ")) {
		t.Fatalf("state layout:\n%s", raw)
	}
	q := New(p.opt)
	q.Refresh(true)
	if q.clients["a"] == nil || q.clients["a"].Port != portOf(p, "a") || q.nextPort != p.nextPort {
		t.Fatalf("reload: client %+v next %d, want port %d next %d",
			q.clients["a"], q.nextPort, portOf(p, "a"), p.nextPort)
	}
	if state, _ := acctState(q, "one@x.io"); state != "bound" {
		t.Fatalf("reloaded account state = %s, want bound", state)
	}
}

// ---------------------------------------------------------------- relay

func TestRelaySpeaksSocks5AndConnect(t *testing.T) {
	// Both ledger nodes lead to one fake node: its log is then in request order.
	n := newFakeNode(t, nil)
	p := testPool(t, setup{
		rows:  []string{row("one@x.io", "u1", 4, "node-a"), row("two@x.io", "u2", 4, "node-b")},
		route: map[string]string{"node-a": n.addr, "node-b": n.addr}})
	port := register(t, p, "alpha")
	code, got := socksCall(t, port, "example.com:443", []byte("ping"))
	if code != 0 || string(got) != "ping" {
		t.Fatalf("socks: code %d echo %q", code, got)
	}
	seen := n.lines()
	if len(seen) != 1 || seen[0] != "u1|"+front+"|example.com:443" {
		t.Fatalf("node saw %q", seen)
	}
	waitFor(t, "meter", func() bool { _, used := acctState(p, "one@x.io"); return used == 8 })

	port = register(t, p, "beta")
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "CONNECT example.org:8443 HTTP/1.1\r\nHost: example.org:8443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	if line, _ := br.ReadString('\n'); line != "HTTP/1.1 200 Connection Established\r\n" {
		t.Fatalf("connect reply %q", line)
	}
	if line, _ := br.ReadString('\n'); line != "\r\n" {
		t.Fatalf("connect reply end %q", line)
	}
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 5)
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != "hello" {
		t.Fatalf("connect echo %q err %v", echo, err)
	}
	seen = n.lines()
	if len(seen) != 2 || seen[1] != "u2|"+front+"|example.org:8443" {
		t.Fatalf("node saw %q", seen)
	}
}

func TestRelayRefusesNonConnect(t *testing.T) {
	n := newFakeNode(t, nil)
	p := testPool(t, setup{rows: []string{row("one@x.io", "u1", 4, "node-a")}, extra: []string{"other"},
		route: map[string]string{"node-a": n.addr}})
	port := register(t, p, "a")
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if line, _ := bufio.NewReader(c).ReadString('\n'); line != "HTTP/1.1 502 Bad Gateway\r\n" {
		t.Fatalf("reply %q", line)
	}
	if seen := n.lines(); len(seen) != 0 {
		t.Fatalf("node was dialed for a plain GET: %q", seen)
	}
}

func TestDeadAccountMovesToSpare(t *testing.T) {
	n := newFakeNode(t, map[string]bool{"u1": true})
	p := testPool(t, setup{
		rows:  []string{row("one@x.io", "u1", 4, "node-a"), row("two@x.io", "u2", 4, "node-a")},
		extra: []string{"node-b"}, route: map[string]string{"node-a": n.addr}})
	port := register(t, p, "a")
	code, got := socksCall(t, port, "example.com:443", []byte("ping"))
	if code != 0 || string(got) != "ping" {
		t.Fatalf("socks: code %d echo %q", code, got)
	}
	if want := []string{"u1|" + front + "|example.com:443", "u2|" + front + "|example.com:443"}; strings.Join(n.lines(), ";") != strings.Join(want, ";") {
		t.Fatalf("node saw %q", n.lines())
	}
	client := clientJSON(t, p, "a")
	if client["account"] != maskEmail("two@x.io") || client["previous"] != maskEmail("one@x.io") || client["state"] != "ok" {
		t.Fatalf("client after swap = %v", client)
	}
	if state, _ := acctState(p, "one@x.io"); state != "dead" {
		t.Fatalf("dead account state = %s", state)
	}
}

func TestNodeFailureMovesToOtherNode(t *testing.T) {
	good := newFakeNode(t, nil)
	p := testPool(t, setup{
		rows:  []string{row("one@x.io", "u1", 4, "bad")},
		extra: []string{"good"},
		route: map[string]string{"bad": closedNode(t), "good": good.addr}})
	port := register(t, p, "a")
	useNode(p, "a", "bad")
	code, got := socksCall(t, port, "example.com:443", []byte("ping"))
	if code != 0 || string(got) != "ping" {
		t.Fatalf("socks: code %d echo %q", code, got)
	}
	if client := clientJSON(t, p, "a"); client["node"] != "good" {
		t.Fatalf("client node = %v, want good", client["node"])
	}
	if state, _ := acctState(p, "one@x.io"); state != "bound" {
		t.Fatalf("one node failure made the account %s", state)
	}
	if len(good.lines()) != 1 {
		t.Fatalf("good node saw %q", good.lines())
	}
}

func TestAccountDeadAfterTwoNodesFail(t *testing.T) {
	dead := closedNode(t)
	p := testPool(t, setup{
		rows:  []string{row("one@x.io", "u1", 4, "bad1"), row("two@x.io", "u2", 4, "bad1")},
		extra: []string{"bad2"},
		route: map[string]string{"bad1": dead, "bad2": dead}})
	port := register(t, p, "a")
	useNode(p, "a", "bad1")
	if code, _ := socksCall(t, port, "example.com:443", []byte("ping")); code != 5 {
		t.Fatalf("socks reply code %d, want 5", code)
	}
	if state, _ := acctState(p, "one@x.io"); state != "dead" {
		t.Fatalf("account state = %s, want dead", state)
	}
	// The supervisor is what moves a client off a dead account.
	p.superviseOnce()
	if client := clientJSON(t, p, "a"); client["account"] != maskEmail("two@x.io") {
		t.Fatalf("client after supervise = %v", client)
	}
}

func TestSoftQuotaSwapsAccount(t *testing.T) {
	n := newFakeNode(t, nil)
	// 0.000001 GiB is 1073 bytes: 92% of it is 987.
	p := testPool(t, setup{
		rows:  []string{row("one@x.io", "u1", 0.000001, "node-a"), row("two@x.io", "u2", 4, "node-b")},
		route: map[string]string{"node-a": n.addr, "node-b": n.addr}})
	port := register(t, p, "a")
	code, got := socksCall(t, port, "example.com:443", bytes.Repeat([]byte("x"), 500))
	if code != 0 || len(got) != 500 {
		t.Fatalf("socks: code %d echo %d bytes", code, len(got))
	}
	waitFor(t, "soft quota swap", func() bool {
		return clientJSON(t, p, "a")["account"] == maskEmail("two@x.io")
	})
	if client := clientJSON(t, p, "a"); client["state"] != "ok" || client["previous"] != maskEmail("one@x.io") {
		t.Fatalf("client = %v", client)
	}
	if state, used := acctState(p, "one@x.io"); state != "exhausted" || used != 1000 {
		t.Fatalf("old account: state %s used %d", state, used)
	}
	st := p.Status()
	if st.Accounts != (accountCounts{Total: 2, Bound: 1, Exhausted: 1}) {
		t.Fatalf("counts = %+v", st.Accounts)
	}
}

func TestRestoreRebindsAndLetsGoneAccountsGo(t *testing.T) {
	n := newFakeNode(t, nil)
	p := testPool(t, setup{
		rows:  []string{row("one@x.io", "u1", 4, "node-a"), row("two@x.io", "u2", 4, "node-b")},
		route: map[string]string{"node-a": n.addr, "node-b": n.addr}})
	register(t, p, "a")
	register(t, p, "b")
	portA, portB := portOf(p, "a"), portOf(p, "b")
	p.Close()
	if err := os.WriteFile(p.opt.Ledger, []byte(row("one@x.io", "u1", 4, "node-a")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	q := New(p.opt)
	q.Refresh(true)
	q.Restore()
	if q.clients["b"] != nil || portOf(q, "a") != portA {
		t.Fatalf("restore: clients %v", q.clientOrder)
	}
	if state, _ := acctState(q, "two@x.io"); state != "dead" {
		t.Fatalf("account without credentials is %s, want dead", state)
	}
	if code, got := socksCall(t, portA, "example.com:443", []byte("ping")); code != 0 || string(got) != "ping" {
		t.Fatalf("socks after restore: code %d echo %q", code, got)
	}
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(portB)), 2*time.Second); err == nil {
		c.Close()
		t.Fatal("released port still serves")
	}
}

func connsOf(rel *Relay) int {
	rel.mu.Lock()
	defer rel.mu.Unlock()
	return len(rel.conns)
}

func TestIdleRelayParksAndWakes(t *testing.T) {
	n := newFakeNode(t, nil)
	p := testPool(t, setup{
		rows:  []string{row("one@x.io", "u1", 4, "node-a"), row("two@x.io", "u2", 4, "node-b")},
		route: map[string]string{"node-a": n.addr, "node-b": n.addr}, idle: 30 * time.Millisecond})
	port := register(t, p, "a")
	p.mu.Lock()
	rel := p.relays["a"]
	p.mu.Unlock()
	p.parkIdle()
	if isParked(t, p, "a") {
		t.Fatal("parked before the idle TTL passed")
	}
	// One request first: the accept loop is in Accept now, not on its way there.
	if code, _ := socksCall(t, port, "example.com:443", []byte("ping")); code != 0 {
		t.Fatalf("request before parking: code %d", code)
	}
	waitFor(t, "the first tunnel to close", func() bool { return connsOf(rel) == 0 })
	rel.lastSeen.Store(time.Now().Add(-time.Hour).UnixNano())
	p.parkIdle()
	if !isParked(t, p, "a") {
		t.Fatal("idle relay not parked")
	}
	if code, got := socksCall(t, port, "example.com:443", []byte("ping")); code != 0 || string(got) != "ping" {
		t.Fatalf("socks to a parked relay: code %d echo %q", code, got)
	}
	if isParked(t, p, "a") {
		t.Fatal("relay still parked after a connection")
	}
	// A relay with a live connection is never parked.
	c, code := socksOpen(t, port, "example.com:443")
	if code != 0 {
		t.Fatalf("second request: code %d", code)
	}
	waitFor(t, "the tunnel to be registered", func() bool { return connsOf(rel) == 1 })
	rel.lastSeen.Store(time.Now().Add(-time.Hour).UnixNano())
	p.parkIdle()
	if isParked(t, p, "a") {
		t.Fatal("relay parked with a live connection")
	}
	c.Close()
	waitFor(t, "the tunnel to close", func() bool { return connsOf(rel) == 0 })
	rel.lastSeen.Store(time.Now().Add(-time.Hour).UnixNano())
	p.parkIdle()
	if !isParked(t, p, "a") {
		t.Fatal("idle relay not parked again")
	}
}

func isParked(t *testing.T, p *Pool, uid string) bool {
	t.Helper()
	raw, err := json.Marshal(p.Status())
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Clients map[string]struct {
			Parked *bool `json:"parked"`
		} `json:"clients"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	parked := st.Clients[uid].Parked
	if parked == nil {
		t.Fatalf("status has no parked flag with lazy start on:\n%s", raw)
	}
	return *parked
}

// ---------------------------------------------------------------- api

type statusDoc2 struct {
	Clients  map[string]map[string]any `json:"clients"`
	Accounts accountCounts             `json:"accounts"`
	Nodes    []Node                    `json:"nodes"`
	Ledger   string                    `json:"ledger"`
	Month    string                    `json:"month"`
	Shortage bool                      `json:"shortage"`
}

func TestAPIRoutes(t *testing.T) {
	n := newFakeNode(t, nil)
	p := testPool(t, setup{
		rows:  []string{row("one@x.io", "u1", 4, "node-a"), row("two@x.io", "u2", 4, "node-b")},
		route: map[string]string{"node-a": n.addr, "node-b": n.addr}})
	h := p.Handler()
	call := func(method, path string) (int, string, map[string]any) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, rec.Body.String(), body
	}
	if code, _, body := call("GET", "/register?uid=bad%20uid"); code != 400 || body["error"] != "uid must match [A-Za-z0-9._-]{1,64}" {
		t.Fatalf("bad uid: %d %v", code, body)
	}
	code, raw, body := call("GET", "/register?uid=a")
	port := body["port"].(float64)
	if code != 200 || len(body) != 10 || !strings.Contains(raw, `"cap_gb": 4.0`) || !strings.Contains(raw, `"used_gb": 0.0`) {
		t.Fatalf("register: %d %s", code, raw)
	}
	if code, _, body := call("GET", "/register?uid=a"); code != 200 || body["port"].(float64) != port {
		t.Fatalf("register again: %d %v", code, body)
	}
	code, raw, _ = call("GET", "/status")
	var st statusDoc2
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatal(err)
	}
	if code != 200 || st.Accounts != (accountCounts{Total: 2, Free: 1, Bound: 1}) || len(st.Nodes) != 2 ||
		st.Month != monthKey() || st.Shortage || len(st.Clients) != 1 || strings.Contains(raw, "parked") {
		t.Fatalf("status: %d %s", code, raw)
	}
	if want := fmt.Sprintf("%s (0 line(s) skipped)", p.opt.Ledger); st.Ledger != want {
		t.Fatalf("ledger = %q, want %q", st.Ledger, want)
	}
	if code, _, body := call("GET", "/accounts"); code != 200 || len(body["accounts"].([]any)) != 2 {
		t.Fatalf("accounts: %d %v", code, body)
	}
	if code, _, body := call("GET", "/nodes"); code != 200 || body["count"].(float64) != 2 {
		t.Fatalf("nodes: %d %v", code, body)
	}
	wantSub := fmt.Sprintf("proxies:\n  - name: ag-a\n    type: socks5\n    server: tail.example\n    port: %d\n    udp: false\n"+
		"proxy-groups:\n  - name: AG\n    type: select\n    proxies: [ag-a]\nrules:\n  - MATCH,AG\n", int(port))
	if code, raw, _ := call("GET", "/sub"); code != 200 || raw != wantSub {
		t.Fatalf("sub: %d %q", code, raw)
	}
	if code, raw, _ := call("GET", "/sub?uid=a"); code != 200 || raw != wantSub {
		t.Fatalf("sub?uid=a: %d %q", code, raw)
	}
	if code, raw, _ := call("GET", "/sub?uid=nobody"); code != 200 || !strings.Contains(raw, "  []\n") || !strings.Contains(raw, "proxies: [DIRECT]") {
		t.Fatalf("sub for nobody: %d %q", code, raw)
	}
	if code, _, body := call("GET", "/rotate?uid=nope"); code != 404 || body["error"] != "unknown uid" {
		t.Fatalf("rotate unknown: %d %v", code, body)
	}
	code, _, body = call("GET", "/rotate?uid=a")
	if code != 200 || body["ok"] != true || body["port"].(float64) != port {
		t.Fatalf("rotate: %d %v", code, body)
	}
	if code, _, body := call("GET", "/delete?uid=nope"); code != 200 || body["deleted"] != false {
		t.Fatalf("delete unknown: %d %v", code, body)
	}
	if code, _, body := call("GET", "/delete?uid=a"); code != 200 || body["deleted"] != true || body["port"].(float64) != port {
		t.Fatalf("delete: %d %v", code, body)
	}
	if st := p.Status(); st.Accounts.Free != 2 || len(st.Clients.keys) != 0 || p.nextPort == p.opt.FrontBase {
		t.Fatalf("after delete: %+v next %d", st.Accounts, p.nextPort)
	}
	if code, raw, _ := call("GET", "/"); code != 200 || raw != uiHTML {
		t.Fatalf("dashboard: %d (%d bytes, want %d)", code, len(raw), len(uiHTML))
	}
	if code, _, body := call("GET", "/nope"); code != 404 || body["error"] != "not found" {
		t.Fatalf("unknown path: %d %v", code, body)
	}
	if code, _, body := call("POST", "/status"); code != 501 {
		t.Fatalf("POST: %d %v", code, body)
	}
}

func TestRegisterRefusesWithoutNodesOrAccounts(t *testing.T) {
	p := testPool(t, setup{rows: []string{row("one@x.io", "u1", 4, "node-a")}, extra: []string{"other"}})
	register(t, p, "a")
	if _, code := p.Register("b"); code != 503 {
		t.Fatalf("register without a spare account: code %d", code)
	}
	solo := testPool(t, setup{rows: []string{row("one@x.io", "u1", 4, "node-a")}})
	if body, code := solo.Register("a"); code != 503 || body.(map[string]any)["error"] != "node shortage: 1 node(s) known, need 2" {
		t.Fatalf("register with one node: %d %v", code, body)
	}
	if _, code := solo.Rotate("a"); code != 404 {
		t.Fatalf("rotate unknown: %d", code)
	}
}
