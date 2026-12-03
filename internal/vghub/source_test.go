package vghub

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testConfig(t *testing.T) Config {
	t.Helper()
	dir := t.TempDir()
	c := Defaults()
	c.Base = dir
	c.PublishDir = filepath.Join(dir, "publish")
	c.InboxDir = filepath.Join(dir, "inbox")
	c.NodesPath = filepath.Join(dir, "nodes.json")
	c.StatsPath = filepath.Join(dir, "stats.json")
	c.HistoryPath = filepath.Join(dir, "history.json")
	c.LockPath = filepath.Join(dir, "lock")
	c.DBPath = filepath.Join(dir, "hub.sqlite")
	c.Now = func() time.Time { return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC) }
	c.Logf = func(string) {}
	c.Stdout = io.Discard
	c.Stderr = io.Discard
	return c.Normalize()
}

func TestConfigEnvAliases(t *testing.T) {
	t.Setenv("HUB_BASE", "/tmp/hub-base")
	t.Setenv("HUB_PUBLISH_DIR", "/tmp/pub")
	t.Setenv("HUB_DB", "/tmp/hub.sqlite")
	t.Setenv("PROBE_TAIL", "12")
	t.Setenv("PUBLISH_MAX", "7")
	t.Setenv("HUB_SHRINK_RATIO", "0.25")
	c := Defaults().Normalize()
	if c.Base != "/tmp/hub-base" || c.PublishDir != "/tmp/pub" || c.DBPath != "/tmp/hub.sqlite" {
		t.Fatalf("base overrides not applied: %+v", c)
	}
	if c.PublishMaxDefault != 7 || c.ShrinkRatio != 0.25 {
		t.Fatalf("numeric env overrides not applied: %+v", c)
	}
}

func TestCSVSource(t *testing.T) {
	ovpn := "client\nproto udp\nremote 1.2.3.4 1194\n"
	b64 := base64.StdEncoding.EncodeToString([]byte(ovpn))
	row := func(host, ip, score, speed, long, cc, sessions, uptime, users, op string) string {
		return strings.Join([]string{host, ip, score, "0", speed, long, cc, sessions, uptime,
			users, "0", "0", op, "x", b64}, ",")
	}
	body := "# HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" +
		row("host1.example", "1.2.3.4", "10.5", "12500000", "Japan", "JP", "15", "172800", "12345", "Op -> 10/30 Mbps| REGION") + "\n" +
		"*,\n" +
		row("host2.example", "5.6.7.8", "x", "0", "Korea", "KR", "0", "0", "0", "K") + "\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, body)
	}))
	defer srv.Close()
	c := testConfig(t)
	c.CSVURL = srv.URL
	records, n, err := c.fetchVPNGateCSV()
	if err != nil || n != len(body) || len(records) != 2 {
		t.Fatalf("csv fetch: err=%v n=%d records=%d", err, n, len(records))
	}
	r := records[0]
	if strOf(r["host"]) != "host1.example" || strOf(r["ip"]) != "1.2.3.4" {
		t.Fatalf("bad host/ip: %+v", r)
	}
	if toInt(r["udp_port"], 0) != 1194 || toInt(r["tcp_port"], 0) != 0 {
		t.Fatalf("ovpn port parse: %+v", r)
	}
	if toInt(r["uptime_days"], 0) != 2 || toInt(r["sessions"], 0) != 15 {
		t.Fatalf("counter parse: %+v", r)
	}
	if toFloat(r["speed_mbps"], 0) != 12.5 {
		t.Fatalf("speed parse: %+v", r)
	}
	if strOf(r["operator"]) != "Op -> 10/30 Mbps| REGION" {
		t.Fatalf("operator raw column expected clean_text only: %q", strOf(r["operator"]))
	}
}

// container value builders -------------------------------------------------

// cName encodes an element name (u32 length including the NUL, no NUL byte).
func cName(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)+1))
	copy(b[4:], s)
	return b
}

// cStr encodes a tag-2 string value (u32 exact byte length).
func cStr(s string) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

func cU32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func cU64(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func cBin(v []byte) []byte {
	b := make([]byte, 4+len(v))
	binary.BigEndian.PutUint32(b, uint32(len(v)))
	copy(b[4:], v)
	return b
}

func cElem(name string, tag uint32, values ...[]byte) []byte {
	var out bytes.Buffer
	out.Write(cName(name))
	out.Write(cU32(tag))
	out.Write(cU32(uint32(len(values))))
	for _, v := range values {
		out.Write(v)
	}
	return out.Bytes()
}

func cContainer(elems ...[]byte) []byte {
	var out bytes.Buffer
	out.Write(cU32(uint32(len(elems))))
	for _, e := range elems {
		out.Write(e)
	}
	return out.Bytes()
}

func buildOfficialFile(t *testing.T, compressed bool) []byte {
	t.Helper()
	inner := cContainer(
		cElem("Fqdn", 2, cStr("host1.example"), cStr("host2.example")),
		cElem("IP", 2, cStr("1.2.3.4"), cStr("5.6.7.8")),
		cElem("CountryShort", 2, cStr("JP"), cStr("KR")),
		cElem("CountryFull", 2, cStr("Japan"), cStr("Korea")),
		cElem("NumClients", 0, cU32(15), cU32(0)),
		cElem("HostName", 2, cStr("Operator A"), cStr("Operator B")),
		cElem("SpeedToJapan", 4, cU64(12500000), cU64(0)),
		cElem("Score", 4, cU64(105000), cU64(0)),
		cElem("Uptime", 4, cU64(172800000), cU64(0)),
		cElem("SslPorts", 2, cStr("80 443"), cStr("")),
		cElem("OpenVpnUdpPorts", 2, cStr("1194,1195"), cStr("")),
		cElem("NumHosts", 0, cU32(2)),
	)
	data := inner
	if compressed {
		var buf bytes.Buffer
		zw := zlib.NewWriter(&buf)
		zw.Write(inner)
		zw.Close()
		data = buf.Bytes()
	}
	top := cContainer(
		cElem("data", 1, cBin(data)),
		cElem("compressed", 0, cU32(boolU32(compressed))),
		cElem("data_size", 0, cU32(uint32(len(data)))),
	)
	key := bytes.Repeat([]byte{0x11}, officialKeyLen)
	sum := sha1.Sum(key)
	payload := rc4Bytes(sum[:], top)
	header := make([]byte, officialPayload)
	if _, err := randRead(header[:officialHeaderLen]); err != nil {
		t.Fatal(err)
	}
	copy(header[officialHeaderLen:], key)
	return append(header, payload...)
}

func boolU32(b bool) uint32 {
	if b {
		return 1
	}
	return 0
}

func TestOfficialDataFile(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		blob := buildOfficialFile(t, compressed)
		hosts, err := decodeOfficialHosts(blob)
		if err != nil {
			t.Fatalf("decode compressed=%v: %v", compressed, err)
		}
		if len(hosts) != 2 {
			t.Fatalf("decoded %d hosts, want 2", len(hosts))
		}
		if strOf(hosts[0]["Fqdn"]) != "host1.example" || strOf(hosts[0]["IP"]) != "1.2.3.4" {
			t.Fatalf("bad row: %+v", hosts[0])
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(buildOfficialFile(t, true))
	}))
	defer srv.Close()
	c := testConfig(t)
	c.OfficialURL = srv.URL
	records, n, err := c.fetchVPNGateOfficial()
	if err != nil || n == 0 || len(records) != 2 {
		t.Fatalf("official fetch: err=%v n=%d records=%d", err, n, len(records))
	}
	r := records[0]
	if toInt(r["tcp_port"], 0) != 443 || toInt(r["udp_port"], 0) != 1194 {
		t.Fatalf("official ports: %+v", r)
	}
	if toInt(r["uptime_days"], 0) != 2 || toInt(r["sessions"], 0) != 15 {
		t.Fatalf("official counters: %+v", r)
	}
	if toFloat(r["speed_mbps"], 0) != 12.5 || toFloat(r["score"], 0) != 105000 {
		t.Fatalf("official rate fields: %+v", r)
	}
}

func TestGiampingSource(t *testing.T) {
	se := strings.Join([]string{
		"9.5", "se1.example", "15 SESSIONS 129 DAYS TOTAL 13,115,880 USERS", "12.5",
		"TCP : 443 UDP : 1194", "JP~Japan~Tokyo~Op -> 10/30", "1.2.3.4",
	}, "\u2022")
	gp := strings.Join([]string{
		"JP12", "portblob", "O", "O", "O", "O", "Tokyo", "Japan", "Op", "region",
		"10/30", "1.2.3.4|::1", "0..", "6.6.6.6", "::6",
	}, "\u2022")
	payload := map[string]any{
		"serversse":  se,
		"serversgp":  gp + "\n",
		"vpngpcfg":   "client\nproto udp\nremote 1.2.3.4 1194\ncipher AES-128-CBC\nauth SHA1\n<ca>CA</ca>\n",
		"userpassgp": "user/pass",
	}
	plain, _ := json.Marshal(payload)
	enc, err := aesEncrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	body := base64.StdEncoding.EncodeToString(enc)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "message=") {
			t.Errorf("missing message query")
		}
		io.WriteString(w, body)
	}))
	defer srv.Close()
	c := testConfig(t)
	c.GiampingURL = srv.URL
	seRecs, gpRecs, gpcfg, n, err := c.fetchGiamping()
	if err != nil || n != len(body) {
		t.Fatalf("giamping: err=%v n=%d", err, n)
	}
	if len(seRecs) != 1 || len(gpRecs) != 1 {
		t.Fatalf("records se=%d gp=%d", len(seRecs), len(gpRecs))
	}
	if strOf(seRecs[0]["host"]) != "se1.example" || toInt(seRecs[0]["tcp_port"], 0) != 443 ||
		strOf(seRecs[0]["country"]) != "JP" || toInt(seRecs[0]["uptime_days"], 0) != 129 {
		t.Fatalf("se record: %+v", seRecs[0])
	}
	if strOf(gpRecs[0]["host"]) != "jp12.giamping.com" || strOf(gpRecs[0]["country"]) != "JP" ||
		toFloat(gpRecs[0]["speed_mbps"], 0) != 30 {
		t.Fatalf("gp record: %+v", gpRecs[0])
	}
	if gpcfg == nil || toInt(gpcfg["port"], 0) != 1194 || strOf(gpcfg["username"]) != "user" ||
		strOf(gpcfg["password"]) != "pass" || strOf(gpcfg["ca"]) != "CA" ||
		strOf(gpcfg["updated_at"]) != c.nowISO() {
		t.Fatalf("gpcfg: %+v", gpcfg)
	}
}

func TestInboxSource(t *testing.T) {
	c := testConfig(t)
	os.MkdirAll(c.InboxDir, 0o755)
	os.WriteFile(filepath.Join(c.InboxDir, "a.txt"),
		[]byte("Host1\n# comment\n195.1.2.3 9.9.9.9\nhost3.example:51820\n"), 0o644)
	records, n := c.fetchInbox()
	if n != 3 || len(records) != 3 {
		t.Fatalf("inbox records=%d n=%d", len(records), n)
	}
	if strOf(records[2]["host"]) != "host3.example" || toInt(records[2]["tcp_port"], 0) != 51820 {
		t.Fatalf("host:port parse: %+v", records[2])
	}
	if _, err := os.Stat(filepath.Join(c.InboxDir, "a.txt")); !os.IsNotExist(err) {
		t.Fatal("inbox file not archived")
	}
	if _, err := os.Stat(filepath.Join(c.InboxDir, "processed", "a.txt")); err != nil {
		t.Fatalf("archive missing: %v", err)
	}
}

func TestCollectFailureIsolation(t *testing.T) {
	c := testConfig(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()
	c.OfficialURL, c.CSVURL, c.GiampingURL = srv.URL, srv.URL, srv.URL
	res := c.Collect()
	for _, name := range []string{"vpngate_official", "vpngate_csv", "giamping", "giamping_gp"} {
		st := res.Stats[name]
		if st.OK || st.Error == nil {
			t.Fatalf("%s should fail but be recorded: %+v", name, st)
		}
	}
	if !res.Stats["inbox"].OK {
		t.Fatalf("inbox should succeed: %+v", res.Stats["inbox"])
	}
}
