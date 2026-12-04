package ws

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startEcho(t *testing.T) (host string, port int, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(c)
		}
	}()
	return "127.0.0.1", addr.Port, func() { _ = ln.Close() }
}

func startFakeSocks(t *testing.T) (port int, stop func()) {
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
			go fakeSocksConn(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func fakeSocksConn(c net.Conn) {
	defer c.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, c, int64(head[1])); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[1] != 1 {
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
	}
	p := make([]byte, 2)
	io.ReadFull(c, p)
	up, err := net.Dial("tcp", net.JoinHostPort(host, itoa(int(binary.BigEndian.Uint16(p)))))
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go io.Copy(up, c)
	io.Copy(c, up)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// freeBlock reserves n consecutive free ports by binding and releasing them.
func freeBlock(t *testing.T, n int) int {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		base := 41000 + int(time.Now().UnixNano()%8000)
		var lns []net.Listener
		ok := true
		for i := 0; i < n; i++ {
			ln, err := net.Listen("tcp", "127.0.0.1:"+itoa(base+i))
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

func socksRoundTrip(t *testing.T, relayAddr, host string, port int, payload string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", relayAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil || greet[0] != 5 {
		t.Fatalf("greet=%v err=%v", greet, err)
	}
	hb := []byte(host)
	req := []byte{5, 1, 0, 3, byte(len(hb))}
	req = append(req, hb...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(c, reply); err != nil || reply[1] != 0 {
		t.Fatalf("reply=%v err=%v", reply, err)
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func TestRelaySocksAndConnect(t *testing.T) {
	host, echoPort, stopEcho := startEcho(t)
	defer stopEcho()
	innerPort, stopInner := startFakeSocks(t)
	defer stopInner()
	port := freePort(t)
	relay, err := startRelay("127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	relay.SetTarget(innerPort)
	addr := net.JoinHostPort("127.0.0.1", itoa(port))
	if got := socksRoundTrip(t, addr, host, echoPort, "hello"); got != "hello" {
		t.Fatalf("echo=%q", got)
	}

	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	req := "CONNECT " + net.JoinHostPort(host, itoa(echoPort)) + " HTTP/1.1\r\nHost: x\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if _, err := io.ReadFull(c, head); err != nil || !strings.Contains(string(head), "200") {
		t.Fatalf("head=%q err=%v", head, err)
	}
	c.Write([]byte("http-echo"))
	buf := make([]byte, 9)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "http-echo" {
		t.Fatalf("echo=%q err=%v", buf, err)
	}
}

func TestRelayKillIdleKeepsActive(t *testing.T) {
	innerPort, stopInner := startFakeSocks(t)
	defer stopInner()
	port := freePort(t)
	relay, err := startRelay("127.0.0.1", port)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	relay.SetTarget(innerPort)
	addr := net.JoinHostPort("127.0.0.1", itoa(port))
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{5, 1, 0})
	io.ReadFull(c, make([]byte, 2))
	host, echoPort, stopEcho := startEcho(t)
	defer stopEcho()
	hb := []byte(host)
	req := []byte{5, 1, 0, 3, byte(len(hb))}
	req = append(req, hb...)
	req = binary.BigEndian.AppendUint16(req, uint16(echoPort))
	c.Write(req)
	io.ReadFull(c, make([]byte, 10))
	relay.KillIdle(innerPort, time.Second, time.Second)
	time.Sleep(100 * time.Millisecond)
	if relay.ActiveFor(innerPort) != 1 {
		t.Fatalf("active=%d, fresh connection must survive", relay.ActiveFor(innerPort))
	}
}

func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	sl := `{"data":[
	  {"name":"US Central","short_name":"US-Central","nodes":[{"hostname":"us1","ip":"198.51.100.1"}]},
	  {"name":"US East","short_name":"US-East","nodes":[{"hostname":"us2","ip":"198.51.100.2"}]},
	  {"name":"Japan","short_name":"JP","nodes":[{"hostname":"jp1","ip":"203.0.113.1"},{"hostname":"paid","ip":"203.0.113.9","pro_only":true}]}]}`
	if err := os.WriteFile(filepath.Join(dir, "serverlist.json"), []byte(sl), 0o644); err != nil {
		t.Fatal(err)
	}
	base := freeBlock(t, 6)
	opt := Options{Base: dir, StatePath: filepath.Join(dir, "state.json"),
		Inbox: filepath.Join(dir, "inbox"), AccDir: filepath.Join(dir, "accounts"),
		Serverlist: filepath.Join(dir, "serverlist.json"),
		Template:   filepath.Join(dir, "template.udp"), LogDir: filepath.Join(dir, "logs"),
		ConfDir: filepath.Join(dir, "conf"), FrontBase: base, InnerBase: base + 100,
		BindHost: "127.0.0.1", PublicHost: "pool.test", APIPerNode: 2,
		QuotaSoft: .92, QuotaProbe: .75, ProbeGap: time.Minute,
		KillReq: 30 * time.Second, KillResp: 15 * time.Second,
		StartTunnel: func(tun *Tunnel) bool { tun.up.Store(true); return true }}
	srv, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		srv.mu.Lock()
		nodes := make([]*runtimeNode, 0, len(srv.nodes))
		for _, n := range srv.nodes {
			nodes = append(nodes, n)
		}
		srv.nodes = map[string]*runtimeNode{}
		srv.mu.Unlock()
		for _, n := range nodes {
			if n.relay != nil {
				n.relay.Close()
			}
			if n.cur != nil {
				n.cur.Stop()
			}
			for _, old := range n.draining {
				old.Stop()
			}
		}
	})
	return srv, dir
}

func writeAccount(t *testing.T, dir, name string) {
	t.Helper()
	inbox := filepath.Join(dir, "inbox")
	_ = os.MkdirAll(inbox, 0o755)
	data := `{"username":"` + name + `","password":"pw","ovpn_user":"` + name +
		`","ovpn_pass":"pw","traffic_max":2147483648}`
	if err := os.WriteFile(filepath.Join(inbox, name+".json"), []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAPIRegisterRotateDelete(t *testing.T) {
	srv, dir := testServer(t)
	for _, name := range []string{"u1", "u2", "u3", "u4"} {
		writeAccount(t, dir, name)
	}
	if n := srv.ingestInbox(); n != 4 {
		t.Fatalf("ingested=%d", n)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/register?uid=n1&country=US", nil))
	if rec.Code != 200 {
		t.Fatalf("register=%d %s", rec.Code, rec.Body)
	}
	var reg map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &reg); err != nil {
		t.Fatal(err)
	}
	if reg["ok"] != true || reg["uid"] != "n1" {
		t.Fatalf("register=%v", reg)
	}
	if int(reg["public_port"].(float64)) != srv.opt.FrontBase {
		t.Fatalf("port=%v base=%d", reg["public_port"], srv.opt.FrontBase)
	}
	if !strings.HasPrefix(reg["socks"].(string), "socks5://pool.test:") {
		t.Fatalf("socks=%v", reg["socks"])
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ui-state", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"instances"`) {
		t.Fatalf("ui-state=%d %s", rec.Code, rec.Body)
	}
	var ui map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ui); err != nil {
		t.Fatal(err)
	}
	if ui["host"] != "pool.test" {
		t.Fatalf("host=%v", ui["host"])
	}
	if len(ui["instances"].([]any)) != 1 {
		t.Fatalf("instances=%v", ui["instances"])
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub?uid=n1", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "name: ws-n1") {
		t.Fatalf("sub=%d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/yaml") {
		t.Fatalf("ctype=%s", ct)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/rotate?uid=n1&country=JP", nil))
	if rec.Code != 200 {
		t.Fatalf("rotate=%d %s", rec.Code, rec.Body)
	}
	var rot map[string]any
	json.Unmarshal(rec.Body.Bytes(), &rot)
	if rot["country"] != "JP" {
		t.Fatalf("rotate=%v", rot)
	}
	time.Sleep(100 * time.Millisecond)
	var node map[string]any
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	json.Unmarshal(rec.Body.Bytes(), &node)
	nodes := node["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("nodes=%v", nodes)
	}
	if nodes[0].(map[string]any)["country"] != "JP" {
		t.Fatalf("after rotate=%v", nodes[0])
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nodes?country=JP", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "jp1") {
		t.Fatalf("nodes=%s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), "paid") {
		t.Fatalf("pro_only leaked: %s", rec.Body)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/delete?uid=n1", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "true") {
		t.Fatalf("delete=%s", rec.Body)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ui-state", nil))
	json.Unmarshal(rec.Body.Bytes(), &ui)
	if len(ui["instances"].([]any)) != 0 {
		t.Fatalf("post-delete=%v", ui["instances"])
	}

	// state survives a restart
	again, err := New(srv.opt)
	if err != nil {
		t.Fatal(err)
	}
	again.mu.Lock()
	_, exists := again.st.Nodes["n1"]
	again.mu.Unlock()
	if exists {
		t.Fatal("deleted node came back")
	}
}

func TestInboxRejectsIncomplete(t *testing.T) {
	srv, dir := testServer(t)
	inbox := filepath.Join(dir, "inbox")
	_ = os.MkdirAll(inbox, 0o755)
	os.WriteFile(filepath.Join(inbox, "bad.json"), []byte(`{"username":"x"}`), 0o644)
	if n := srv.ingestInbox(); n != 0 {
		t.Fatalf("ingested=%d", n)
	}
	if _, err := os.Stat(filepath.Join(inbox, "bad.json.bad")); err != nil {
		t.Fatal("rejected file not quarantined")
	}
}

func TestEmptyPoolKeepsReservation(t *testing.T) {
	srv, _ := testServer(t)
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/register?uid=empty&country=US", nil))
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "account pool empty") {
		t.Fatalf("register=%d %s", rec.Code, rec.Body)
	}
	srv.mu.Lock()
	meta := srv.st.Nodes["empty"]
	srv.mu.Unlock()
	if meta == nil || meta.PublicPort != srv.opt.FrontBase {
		t.Fatalf("reservation lost: %+v", meta)
	}
}

// A register whose tunnel cannot come up keeps the uid and its public port:
// the retry on another server lands on the same port.
func TestFailedProvisionKeepsPublicPort(t *testing.T) {
	srv, dir := testServer(t)
	writeAccount(t, dir, "u1")
	srv.ingestInbox()
	srv.opt.StartTunnel = func(tun *Tunnel) bool {
		if tun.NodeIP == "198.51.100.1" {
			tun.lastErr = "tunnel failed"
			return false
		}
		tun.up.Store(true)
		return true
	}
	reg := func(q string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/register?uid=dead1"+q, nil))
		return rec
	}
	if rec := reg("&node=198.51.100.1&cc=US"); rec.Code != 500 {
		t.Fatalf("dead register=%d %s", rec.Code, rec.Body)
	}
	srv.mu.Lock()
	meta := srv.st.Nodes["dead1"]
	srv.mu.Unlock()
	if meta == nil || meta.PublicPort != srv.opt.FrontBase {
		t.Fatalf("reservation lost: %+v", meta)
	}
	rec := reg("&node=198.51.100.2&cc=US")
	if rec.Code != 200 {
		t.Fatalf("retry=%d %s", rec.Code, rec.Body)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if int(got["public_port"].(float64)) != meta.PublicPort {
		t.Fatalf("port moved: %v want %d", got["public_port"], meta.PublicPort)
	}
}

// The supervisor replaces a server that will not connect instead of deleting
// the node, and the public port does not change.
func TestSupervisorMovesDeadServerToAnotherFreeOne(t *testing.T) {
	srv, dir := testServer(t)
	writeAccount(t, dir, "u1")
	srv.ingestInbox()
	srv.opt.StartTunnel = func(tun *Tunnel) bool {
		if tun.NodeIP == "198.51.100.1" {
			tun.lastErr = "tunnel failed"
			return false
		}
		tun.up.Store(true)
		return true
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost,
		"/register?uid=move1&node=198.51.100.1&cc=US", nil))
	if rec.Code != 500 {
		t.Fatalf("dead register=%d %s", rec.Code, rec.Body)
	}
	sl := `{"data":[{"name":"US East","short_name":"US-East","nodes":[{"hostname":"us2","ip":"198.51.100.2"}]}]}`
	if err := os.WriteFile(filepath.Join(dir, "serverlist.json"), []byte(sl), 0o644); err != nil {
		t.Fatal(err)
	}
	srv.superviseOnce()
	srv.mu.Lock()
	meta, n := srv.st.Nodes["move1"], srv.nodes["move1"]
	srv.mu.Unlock()
	if meta == nil {
		t.Fatal("node deleted")
	}
	if meta.NodeIP != "198.51.100.2" || meta.PublicPort != srv.opt.FrontBase {
		t.Fatalf("meta=%+v", meta)
	}
	if n == nil || n.cur == nil || !n.cur.Up() {
		t.Fatalf("tunnel not up: %+v", n)
	}
}

// A tunnel that died on a healthy server comes back on that server, and a
// node with no tunnel reuses its reserved slot instead of burning a new one.
func TestReprovisionKeepsHealthyServerAndReservedSlot(t *testing.T) {
	srv, dir := testServer(t)
	writeAccount(t, dir, "u1")
	writeAccount(t, dir, "u2")
	srv.ingestInbox()
	srv.opt.StartTunnel = func(tun *Tunnel) bool {
		if tun.NodeIP == "198.51.100.1" {
			tun.lastErr = "tunnel failed"
			return false
		}
		tun.up.Store(true)
		return true
	}
	h := srv.Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost,
		"/register?uid=live1&node=198.51.100.2&cc=US", nil))
	if rec.Code != 200 {
		t.Fatalf("register=%d %s", rec.Code, rec.Body)
	}
	srv.mu.Lock()
	srv.nodes["live1"].cur.up.Store(false)
	before := srv.st.NextSlot
	srv.mu.Unlock()
	m, err := srv.reprovision("live1")
	if err != "" || m == nil {
		t.Fatalf("reprovision meta=%+v err=%q", m, err)
	}
	srv.mu.Lock()
	ip, burnt := srv.st.Nodes["live1"].NodeIP, srv.st.NextSlot-before
	srv.mu.Unlock()
	if ip != "198.51.100.2" {
		t.Fatalf("healthy server replaced by %s", ip)
	}
	if burnt != 1 {
		t.Fatalf("a live node takes one new slot, took %d", burnt)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost,
		"/register?uid=dead2&node=198.51.100.1&cc=US", nil))
	if rec.Code != 500 {
		t.Fatalf("dead register=%d %s", rec.Code, rec.Body)
	}
	srv.mu.Lock()
	port, before := srv.st.Nodes["dead2"].PublicPort, srv.st.NextSlot
	srv.mu.Unlock()
	sl := `{"data":[{"name":"US East","short_name":"US-East","nodes":[{"hostname":"us2","ip":"198.51.100.2"}]}]}`
	if err := os.WriteFile(filepath.Join(dir, "serverlist.json"), []byte(sl), 0o644); err != nil {
		t.Fatal(err)
	}
	srv.superviseOnce()
	srv.mu.Lock()
	meta, n, burnt := srv.st.Nodes["dead2"], srv.nodes["dead2"], srv.st.NextSlot-before
	srv.mu.Unlock()
	if meta == nil || meta.PublicPort != port || meta.NodeIP != "198.51.100.2" {
		t.Fatalf("meta=%+v port=%d", meta, port)
	}
	if n == nil || n.cur == nil || n.cur.Slot != meta.PrimarySlot || burnt != 0 {
		t.Fatalf("reserved slot not reused: burnt=%d node=%+v", burnt, n)
	}
}
