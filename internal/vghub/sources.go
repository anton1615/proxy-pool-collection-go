package vghub

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- http

func (c Config) httpGet(url, label string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UA)
	resp, err := c.HTTPClient().Do(req)
	if err != nil {
		// The live script retries TLS-verification failures with verify=False.
		if strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "tls") {
			c.log("WARN %s: TLS verification failed (%s); retrying with verify=False", label, err)
			req2, _ := http.NewRequest(http.MethodGet, url, nil)
			req2.Header.Set("User-Agent", c.UA)
			resp2, err2 := insecureClient(c).Do(req2)
			if err2 != nil {
				return nil, err2
			}
			defer resp2.Body.Close()
			if resp2.StatusCode >= 400 {
				return nil, fmt.Errorf("HTTP %d", resp2.StatusCode)
			}
			return io.ReadAll(resp2.Body)
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// ---------------------------------------------------------------- CSV

func (c Config) fetchVPNGateCSV() ([]Node, int, error) {
	raw, err := c.httpGet(c.CSVURL, "vpngate_csv")
	if err != nil {
		return nil, 0, err
	}
	nbytes := len(raw)
	text := string(raw)
	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" || strings.HasPrefix(ln, "*") {
			continue
		}
		kept = append(kept, ln)
	}
	records := []Node{}
	r := csv.NewReader(strings.NewReader(strings.Join(kept, "\n")))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nbytes, err
		}
		if len(row) < 15 || strings.HasPrefix(row[0], "#") {
			continue
		}
		host := stripHost(row[0])
		if host == "" {
			continue
		}
		rec := Node{"host": host}
		withIP(rec, row[1])
		if score, ok := parseFloatOK(row[2]); ok {
			rec["score"] = round4(score)
		}
		if speed, ok := parseFloatOK(row[4]); ok {
			rec["speed_mbps"] = round3(speed / 1e6)
		}
		if strings.TrimSpace(row[5]) != "" {
			rec["country_long"] = cleanText(row[5])
		}
		if strings.TrimSpace(row[6]) != "" {
			cc := cleanText(row[6])
			if len(cc) > 2 {
				cc = cc[:2]
			}
			rec["country"] = strings.ToUpper(cc)
		}
		if sessions, ok := parseIntOK(row[7]); ok {
			rec["sessions"] = sessions
		}
		if uptime, ok := parseIntOK(row[8]); ok && uptime != 0 {
			rec["uptime_days"] = uptime / 86400
		}
		if users, ok := parseIntOK(row[9]); ok {
			rec["total_users"] = users
		}
		if strings.TrimSpace(row[12]) != "" {
			rec["operator"] = cleanText(row[12])
		}
		cfg := ""
		if blob := strings.TrimSpace(row[len(row)-1]); blob != "" {
			if dec, derr := base64.StdEncoding.DecodeString(blob); derr == nil {
				cfg = string(dec)
			}
		}
		if m := reRemote.FindStringSubmatch(cfg); m != nil {
			port, _ := strconv.ParseInt(m[2], 10, 64)
			proto := "tcp"
			if pm := reProto.FindStringSubmatch(cfg); pm != nil {
				proto = strings.ToLower(pm[1])
			}
			if port != 0 {
				if strings.HasPrefix(proto, "udp") {
					rec["udp_port"] = port
				} else {
					rec["tcp_port"] = port
				}
			}
			remoteHost := stripHost(m[1])
			if remoteHost != "" && remoteHost != host {
				ips, _ := rec["ips"].([]string)
				rec["ips"] = append(ips, remoteHost)
			}
		}
		records = append(records, rec)
	}
	return records, nbytes, nil
}

// ---------------------------------------------------------------- giamping

var (
	giampingKey, _ = hex.DecodeString("644b386d5832765034774c377254316e51396b4a356859337341366643307542")
	giampingIV, _  = hex.DecodeString("644b386d5832765034774c377254316e")
)

const giampingAdsIDs = "cd8b56a4e7fff3afa4695ad05bd76d6e"

func pkcs7Pad(b []byte, block int) []byte {
	pad := block - len(b)%block
	out := make([]byte, len(b)+pad)
	copy(out, b)
	for i := len(b); i < len(out); i++ {
		out[i] = byte(pad)
	}
	return out
}

func pkcs7Unpad(b []byte, block int) ([]byte, error) {
	if len(b) == 0 || len(b)%block != 0 {
		return nil, errors.New("invalid PKCS7 length")
	}
	pad := int(b[len(b)-1])
	if pad == 0 || pad > block || pad > len(b) {
		return nil, errors.New("invalid PKCS7 padding")
	}
	return b[:len(b)-pad], nil
}

func aesEncrypt(plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(giampingKey)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plain, aes.BlockSize)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, giampingIV).CryptBlocks(out, padded)
	return out, nil
}

func aesDecrypt(blob []byte) ([]byte, error) {
	block, err := aes.NewCipher(giampingKey)
	if err != nil {
		return nil, err
	}
	if len(blob)%aes.BlockSize != 0 {
		return nil, errors.New("ciphertext is not a multiple of the block size")
	}
	out := make([]byte, len(blob))
	cipher.NewCBCDecrypter(block, giampingIV).CryptBlocks(out, blob)
	return pkcs7Unpad(out, aes.BlockSize)
}

func giampingMessage(now time.Time) string {
	ident := uuid4()
	sum := md5.Sum([]byte(ident))
	plain := fmt.Sprintf("magicnum=1&&unixtime=%d&uuid=%s&hashed=%s&package=com.giamping.sevpn"+
		"&version=20261001&mobile=samsung SM-A315G 12 S&adsids=%s&note=INITIALIZE",
		now.UnixMilli(), ident, hex.EncodeToString(sum[:]), giampingAdsIDs)
	enc, err := aesEncrypt([]byte(plain))
	if err != nil {
		return ""
	}
	return strings.ReplaceAll(base64.StdEncoding.EncodeToString(enc), "+", "CRYPTO")
}

func uuid4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func parseSessionsBlob(text string) Node {
	out := Node{}
	if m := reSessions.FindStringSubmatch(text); m != nil {
		v, _ := strconv.ParseInt(m[1], 10, 64)
		out["sessions"] = v
	}
	if m := reDays.FindStringSubmatch(text); m != nil {
		v, _ := strconv.ParseInt(m[1], 10, 64)
		out["uptime_days"] = v
	} else if reMinutes.MatchString(text) {
		out["uptime_days"] = int64(0)
	}
	if m := reUsers.FindStringSubmatch(text); m != nil {
		v, _ := strconv.ParseInt(strings.ReplaceAll(m[1], ",", ""), 10, 64)
		out["total_users"] = v
	}
	return out
}

func parseGPRecord(line string) Node {
	parts := strings.Split(strings.TrimRight(line, "\n"), "\u2022")
	if len(parts) < 14 {
		return nil
	}
	name := cleanText(parts[0])
	if name == "" {
		return nil
	}
	host := stripHost(name + ".giamping.com")
	if host == "" {
		return nil
	}
	rec := Node{"host": host}
	cc := strings.ToUpper(safeSlice(name, 0, 2))
	if reGPCC.MatchString(cc) {
		rec["country"] = cc
	}
	if city := cleanText(parts[6]); city != "" {
		rec["city"] = city
	}
	if long := cleanText(parts[7]); long != "" {
		rec["country_long"] = long
	}
	if op := cleanOperator(parts[8]); op != "" {
		rec["operator"] = op
	}
	speedParts := strings.Split(parts[10], "/")
	if len(speedParts) > 1 {
		if speed, ok := parseFloatOK(speedParts[1]); ok {
			rec["speed_mbps"] = round3(speed)
		}
	}
	withIP(rec, parts[13])
	return rec
}

func parseGPConfig(payload map[string]any) Node {
	text := strings.ReplaceAll(strOf(payload["vpngpcfg"]), "\r\n", "\n")
	if text == "" {
		return nil
	}
	reCA := regexp.MustCompile(`(?is)<ca>([\s\S]*?)</ca>`)
	ca := ""
	if m := reCA.FindStringSubmatch(text); m != nil {
		ca = strings.TrimSpace(m[1])
	}
	userpass := strings.TrimSpace(strOf(payload["userpassgp"]))
	slash := strings.Index(userpass, "/")
	user, pass := "", ""
	if slash > 0 {
		user = strings.TrimSpace(userpass[:slash])
		pass = strings.TrimSpace(userpass[slash+1:])
	}
	if ca == "" || user == "" || pass == "" {
		return nil
	}
	pick := func(pattern, def string) string {
		re := regexp.MustCompile(pattern)
		if m := re.FindStringSubmatch(text); m != nil {
			return strings.TrimSpace(m[1])
		}
		return def
	}
	port, _ := strconv.ParseInt(pick(`(?i)\bremote\s+\S+\s+(\d+)`, "443"), 10, 64)
	if port == 0 {
		port = 443
	}
	return Node{
		"proto":      strings.ToLower(pick(`(?i)\bproto\s+(\S+)`, "udp")),
		"port":       port,
		"cipher":     pick(`(?i)\bcipher\s+(\S+)`, "AES-128-CBC"),
		"auth":       pick(`(?i)\bauth\s+(\S+)`, "SHA1"),
		"ca":         ca,
		"username":   user,
		"password":   pass,
		"updated_at": "",
	}
}

func (c Config) fetchGiamping() (se, gp []Node, gpcfg Node, nbytes int, err error) {
	raw, err := c.httpGet(c.GiampingURL+"?message="+giampingMessage(c.Now()), "giamping")
	if err != nil {
		return nil, nil, nil, 0, err
	}
	nbytes = len(raw)
	blob, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(raw)))
	if err != nil {
		return nil, nil, nil, nbytes, err
	}
	plain, err := aesDecrypt(blob)
	if err != nil {
		return nil, nil, nil, nbytes, err
	}
	var payload map[string]any
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, nil, nil, nbytes, err
	}
	for _, line := range strings.Split(strOf(payload["serversse"]), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "\u2022") {
			continue
		}
		parts := strings.Split(strings.TrimRight(line, "\n"), "\u2022")
		if len(parts) < 7 {
			continue
		}
		host := stripHost(parts[1])
		if host == "" {
			continue
		}
		rec := Node{"host": host}
		if score, ok := parseFloatOK(parts[0]); ok {
			rec["score"] = round4(score)
		}
		for k, v := range parseSessionsBlob(parts[2]) {
			rec[k] = v
		}
		if speed, ok := parseFloatOK(parts[3]); ok {
			rec["speed_mbps"] = round3(speed)
		}
		if m := reTCPPort.FindStringSubmatch(parts[4]); m != nil {
			v, _ := strconv.ParseInt(m[1], 10, 64)
			rec["tcp_port"] = v
		}
		if m := reUDPPort.FindStringSubmatch(parts[4]); m != nil {
			v, _ := strconv.ParseInt(m[1], 10, 64)
			rec["udp_port"] = v
		}
		geoRaw := strings.Split(parts[5], "~")
		geo := make([]string, len(geoRaw))
		for i := range geoRaw {
			geo[i] = cleanText(geoRaw[i])
		}
		if len(geo) > 0 && geo[0] != "" {
			cc := geo[0]
			if len(cc) > 2 {
				cc = cc[:2]
			}
			rec["country"] = strings.ToUpper(cc)
		}
		if len(geo) > 1 && geo[1] != "" {
			rec["country_long"] = geo[1]
		}
		if len(geo) > 2 && geo[2] != "" {
			rec["city"] = geo[2]
		}
		if len(geo) > 3 && geo[3] != "" {
			rec["operator"] = cleanOperator(geo[3])
		}
		withIP(rec, parts[6])
		se = append(se, rec)
	}
	for _, line := range strings.Split(strOf(payload["serversgp"]), "\n") {
		if rec := parseGPRecord(line); rec != nil {
			gp = append(gp, rec)
		}
	}
	gpcfg = parseGPConfig(payload)
	if gpcfg != nil {
		gpcfg["updated_at"] = c.nowISO()
	}
	return se, gp, gpcfg, nbytes, nil
}

// ---------------------------------------------------------------- inbox

func (c Config) fetchInbox() ([]Node, int) {
	records := []Node{}
	entries, err := os.ReadDir(c.InboxDir)
	if err != nil {
		return records, 0
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(c.InboxDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			c.log("WARN inbox: cannot read %s: %s", name, err)
			continue
		}
		for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			host, ip := "", ""
			var port int64
			if m := reHostPort.FindStringSubmatch(line); m != nil {
				host = m[1]
				port, _ = strconv.ParseInt(m[2], 10, 64)
			} else {
				tokens := strings.Fields(line)
				if len(tokens) == 0 {
					continue
				}
				host = tokens[0]
				if len(tokens) > 1 && reIP.MatchString(strings.TrimSpace(tokens[1])) {
					ip = strings.TrimSpace(tokens[1])
				}
			}
			host = stripHost(host)
			if host == "" {
				continue
			}
			rec := Node{"host": host}
			withIP(rec, ip)
			if port != 0 {
				rec["tcp_port"] = port
			}
			records = append(records, rec)
		}
		done := filepath.Join(c.InboxDir, "processed")
		if err := os.MkdirAll(done, 0o755); err != nil {
			c.log("WARN inbox: cannot archive %s: %s", name, err)
			continue
		}
		target := filepath.Join(done, name)
		if _, err := os.Stat(target); err == nil {
			target = filepath.Join(done, name+"."+strings.ReplaceAll(c.nowISO(), ":", ""))
		}
		if err := os.Rename(path, target); err != nil {
			c.log("WARN inbox: cannot archive %s: %s", name, err)
		}
	}
	return records, len(records)
}

// ---------------------------------------------------------------- official data file

const (
	officialHeaderLen = 0xF0
	officialKeyLen    = 0x14
	officialPayload   = officialHeaderLen + officialKeyLen
)

func rc4Bytes(key, data []byte) []byte {
	var state [256]byte
	for i := range state {
		state[i] = byte(i)
	}
	j := 0
	for i := range 256 {
		j = (j + int(state[i]) + int(key[i%len(key)])) & 0xFF
		state[i], state[j] = state[j], state[i]
	}
	out := make([]byte, len(data))
	i, j := 0, 0
	for n, b := range data {
		i = (i + 1) & 0xFF
		j = (j + int(state[i])) & 0xFF
		state[i], state[j] = state[j], state[i]
		out[n] = b ^ state[(int(state[i])+int(state[j]))&0xFF]
	}
	return out
}

type containerReader struct {
	b []byte
	o int
}

func (r *containerReader) u32() (uint32, error) {
	if r.o+4 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint32(r.b[r.o:])
	r.o += 4
	return v, nil
}

func (r *containerReader) u64() (uint64, error) {
	if r.o+8 > len(r.b) {
		return 0, io.ErrUnexpectedEOF
	}
	v := binary.BigEndian.Uint64(r.b[r.o:])
	r.o += 8
	return v, nil
}

func (r *containerReader) raw(size int) ([]byte, error) {
	if size < 0 || r.o+size > len(r.b) {
		return nil, fmt.Errorf("truncated container (want %d bytes at %d of %d)", size, r.o, len(r.b))
	}
	chunk := r.b[r.o : r.o+size]
	r.o += size
	return chunk, nil
}

func (r *containerReader) str() (string, error) {
	size, err := r.u32()
	if err != nil {
		return "", err
	}
	if size == 0 {
		return "", nil
	}
	chunk, err := r.raw(int(size) - 1)
	if err != nil {
		return "", err
	}
	return string(chunk), nil
}

func (r *containerReader) value(tag uint32) (any, error) {
	switch tag {
	case 0:
		return r.u32()
	case 1:
		size, err := r.u32()
		if err != nil {
			return nil, err
		}
		return r.raw(int(size))
	case 2:
		size, err := r.u32()
		if err != nil {
			return nil, err
		}
		chunk, err := r.raw(int(size))
		return string(chunk), err
	case 3:
		size, err := r.u32()
		if err != nil {
			return nil, err
		}
		chunk, err := r.raw(int(size))
		if err != nil {
			return nil, err
		}
		decoded, derr := base64.StdEncoding.DecodeString(string(chunk))
		if derr != nil {
			return nil, nil
		}
		return decoded, nil
	case 4:
		return r.u64()
	}
	return nil, fmt.Errorf("unknown container value type %d at %d", tag, r.o)
}

type containerElem struct {
	tag    uint32
	values []any
}

func (r *containerReader) elements(count int) (map[string]containerElem, error) {
	out := make(map[string]containerElem, count)
	for range count {
		name, err := r.str()
		if err != nil {
			return nil, err
		}
		tag, err := r.u32()
		if err != nil {
			return nil, err
		}
		n, err := r.u32()
		if err != nil {
			return nil, err
		}
		vals := make([]any, 0, n)
		for k := uint32(0); k < n; k++ {
			v, err := r.value(tag)
			if err != nil {
				return nil, err
			}
			vals = append(vals, v)
		}
		out[name] = containerElem{tag: tag, values: vals}
	}
	return out, nil
}

func parseContainer(buf []byte) (map[string]containerElem, error) {
	r := &containerReader{b: buf}
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	// Every element needs at least 12 bytes; a larger count is corrupt data,
	// never a legitimate container. This also bounds allocation on garbage.
	if int(n) > len(buf)/12+1 {
		return nil, fmt.Errorf("container declares %d elements for %d bytes", n, len(buf))
	}
	return r.elements(int(n))
}

func decodeOfficialHosts(blob []byte) ([]map[string]any, error) {
	if len(blob) <= officialPayload {
		return nil, fmt.Errorf("data file too small (%d bytes)", len(blob))
	}
	sum := sha1.Sum(blob[officialHeaderLen:officialPayload])
	plain := rc4Bytes(sum[:], blob[officialPayload:])
	top, err := parseContainer(plain)
	if err != nil {
		return nil, err
	}
	dataElem, ok := top["data"]
	if !ok || len(dataElem.values) == 0 {
		return nil, errors.New("data file container has no 'data' element")
	}
	hostData, ok := dataElem.values[0].([]byte)
	if !ok {
		return nil, errors.New("'data' element is not binary")
	}
	if comp, ok := top["compressed"]; ok && len(comp.values) > 0 {
		if toInt(comp.values[0], 0) != 0 {
			zr, err := zlib.NewReader(bytes.NewReader(hostData))
			if err != nil {
				return nil, err
			}
			hostData, err = io.ReadAll(zr)
			zr.Close()
			if err != nil {
				return nil, err
			}
		}
	}
	fields, err := parseContainer(hostData)
	if err != nil {
		return nil, err
	}
	cols := map[string][]any{}
	maxRows := 0
	for name, elem := range fields {
		if len(elem.values) <= 1 {
			continue // scalar metadata, not a column
		}
		cols[name] = elem.values
		if len(elem.values) > maxRows {
			maxRows = len(elem.values)
		}
	}
	hosts := make([]map[string]any, 0, maxRows)
	for i := range maxRows {
		row := map[string]any{}
		for name, vals := range cols {
			if i >= len(vals) {
				row[name] = nil
				continue
			}
			v := vals[i]
			if b, ok := v.([]byte); ok {
				row[name] = string(b)
			} else {
				row[name] = v
			}
		}
		hosts = append(hosts, row)
	}
	return hosts, nil
}

func portFromSSL(v any) int64 {
	parts := strings.Fields(strOf(v))
	nums := make([]string, 0, len(parts))
	for _, p := range parts {
		if _, err := strconv.Atoi(p); err == nil {
			nums = append(nums, p)
		}
	}
	if len(nums) == 0 {
		return 0
	}
	for _, p := range nums {
		if p == "443" {
			return 443
		}
	}
	n, _ := strconv.ParseInt(nums[0], 10, 64)
	return n
}

func firstPort(v any) int64 {
	m := reDigits.FindString(strOf(v))
	if m == "" {
		return 0
	}
	n, _ := strconv.ParseInt(m, 10, 64)
	return n
}

func (c Config) fetchVPNGateOfficial() ([]Node, int, error) {
	raw, err := c.httpGet(c.OfficialURL, "vpngate_official")
	if err != nil {
		return nil, 0, err
	}
	hosts, err := decodeOfficialHosts(raw)
	if err != nil {
		return nil, len(raw), err
	}
	records := make([]Node, 0, len(hosts))
	for _, row := range hosts {
		host := stripHost(strOf(row["Fqdn"]))
		if host == "" {
			continue
		}
		rec := Node{"host": host}
		withIP(rec, strOf(row["IP"]))
		if cc := cleanText(strOf(row["CountryShort"])); cc != "" {
			if len(cc) > 2 {
				cc = cc[:2]
			}
			rec["country"] = strings.ToUpper(cc)
		}
		if long := cleanText(strOf(row["CountryFull"])); long != "" {
			rec["country_long"] = long
		}
		if sessions, ok := intOK(row["NumClients"]); ok {
			rec["sessions"] = sessions
		}
		if op := cleanText(strOf(row["HostName"])); op != "" {
			rec["operator"] = op
		}
		if speed, ok := numberOK(row["SpeedToJapan"]); ok && speed != 0 {
			rec["speed_mbps"] = round3(speed / 1e6)
		}
		if score, ok := numberOK(row["Score"]); ok {
			rec["score"] = round4(score)
		}
		if uptime, ok := intOK(row["Uptime"]); ok && uptime != 0 {
			rec["uptime_days"] = uptime / 86400000
		}
		if tcp := portFromSSL(row["SslPorts"]); tcp != 0 {
			rec["tcp_port"] = tcp
		}
		if udp := firstPort(row["OpenVpnUdpPorts"]); udp != 0 {
			rec["udp_port"] = udp
		}
		records = append(records, rec)
	}
	return records, len(raw), nil
}

// ---------------------------------------------------------------- collect

func blankSourceStats() map[string]SourceStat {
	out := make(map[string]SourceStat, len(SourceOrder))
	for _, name := range SourceOrder {
		out[name] = SourceStat{OK: false, Count: 0, Seconds: 0, Error: nil}
	}
	return out
}

// SourceStat is one source's round outcome (error body matches the live JSON).
type SourceStat struct {
	OK      bool    `json:"ok"`
	Count   int     `json:"count"`
	Seconds float64 `json:"seconds"`
	Error   *string `json:"error"`
}

// CollectResult is one collection pass.
type CollectResult struct {
	Records map[string][]Node
	Stats   map[string]SourceStat
	Bytes   int64
	GPCfg   Node
}

// Collect runs every fetch source; a single failure never aborts the round.
func (c Config) Collect() CollectResult {
	res := CollectResult{
		Records: make(map[string][]Node, len(SourceOrder)),
		Stats:   blankSourceStats(),
	}
	for _, name := range SourceOrder {
		res.Records[name] = []Node{}
	}
	for _, name := range FetchSources {
		started := time.Now()
		switch name {
		case "giamping":
			se, gp, gpcfg, nbytes, err := c.fetchGiamping()
			seconds := round2(time.Since(started).Seconds())
			if err != nil {
				msg := fmt.Sprintf("%s: %s", errType(err), truncate(err.Error(), 300))
				st := res.Stats[name]
				st.OK, st.Count, st.Seconds, st.Error = false, 0, seconds, &msg
				res.Stats[name] = st
				st = res.Stats["giamping_gp"]
				st.OK, st.Count, st.Seconds, st.Error = false, 0, seconds, &msg
				res.Stats["giamping_gp"] = st
				c.log("source=%-16s ok=0 seconds=%5.2f error=%s", name, seconds, msg)
				continue
			}
			res.Records["giamping"] = se
			res.Records["giamping_gp"] = gp
			st := res.Stats["giamping"]
			st.OK, st.Count, st.Seconds = true, len(se), seconds
			res.Stats["giamping"] = st
			st = res.Stats["giamping_gp"]
			st.OK, st.Count, st.Seconds = true, len(gp), seconds
			res.Stats["giamping_gp"] = st
			res.Bytes += int64(nbytes)
			res.GPCfg = gpcfg
			c.log("source=%-16s ok=1 count=%-5d seconds=%5.2f bytes=%s", name, len(se), seconds, bytesLabel(nbytes))
			continue
		}
		var records []Node
		var nbytes int
		var err error
		switch name {
		case "vpngate_official":
			records, nbytes, err = c.fetchVPNGateOfficial()
		case "vpngate_csv":
			records, nbytes, err = c.fetchVPNGateCSV()
		case "inbox":
			records, nbytes = c.fetchInbox()
		}
		seconds := round2(time.Since(started).Seconds())
		if err != nil {
			msg := fmt.Sprintf("%s: %s", errType(err), truncate(err.Error(), 300))
			st := res.Stats[name]
			st.OK, st.Count, st.Seconds, st.Error = false, 0, seconds, &msg
			res.Stats[name] = st
			c.log("source=%-16s ok=0 seconds=%5.2f error=%s", name, seconds, msg)
			continue
		}
		res.Records[name] = records
		st := res.Stats[name]
		st.OK, st.Count, st.Seconds = true, len(records), seconds
		res.Stats[name] = st
		if name != "inbox" {
			res.Bytes += int64(nbytes)
		}
		c.log("source=%-16s ok=1 count=%-5d seconds=%5.2f bytes=%s", name, len(records), seconds, bytesLabel(nbytes))
	}
	if res.Stats["giamping_gp"].OK {
		c.log("source=%-16s ok=1 count=%-5d seconds=%5.2f gpcfg=%s", "giamping_gp",
			res.Stats["giamping_gp"].Count, res.Stats["giamping_gp"].Seconds,
			yesNo(res.GPCfg != nil))
	}
	return res
}

// ---------------------------------------------------------------- helpers

func parseFloatOK(s string) (float64, bool) {
	t := strings.TrimSpace(strings.ReplaceAll(s, ",", ""))
	if t == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

func parseIntOK(s string) (int64, bool) {
	f, ok := parseFloatOK(s)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

// numberOK accepts a JSON/container number or numeric string (Python to_float).
func numberOK(v any) (float64, bool) {
	switch v.(type) {
	case nil:
		return 0, false
	case int64, uint64, uint32, float64, int:
		return toFloat(v, 0), true
	}
	return parseFloatOK(strOf(v))
}

func intOK(v any) (int64, bool) {
	switch v.(type) {
	case nil:
		return 0, false
	}
	s := strOf(v)
	if s == "" {
		switch x := v.(type) {
		case int64, uint64, uint32, float64:
			return toInt(x, 0), true
		}
		return 0, false
	}
	return parseIntOK(s)
}

func safeSlice(s string, from, to int) string {
	if from > len(s) {
		return ""
	}
	if to > len(s) {
		to = len(s)
	}
	return s[from:to]
}

func round2(f float64) float64 { return math.RoundToEven(f*100) / 100 }
func round3(f float64) float64 { return math.RoundToEven(f*1000) / 1000 }
func round4(f float64) float64 { return math.RoundToEven(f*10000) / 10000 }
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func errType(err error) string {
	return fmt.Sprintf("%T", err)
}

func bytesLabel(n int) string {
	if n == 0 {
		return "0"
	}
	return strconv.Itoa(n)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
