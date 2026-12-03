package urnspeed

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/anton1615/proxy-pool-collection-go/internal/supervise"
)

// SocksAlive does the cheap SOCKS5 CONNECT to 1.1.1.1:443 and reports the rtt.
func SocksAlive(port int, timeout time.Duration) (bool, float64) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), timeout)
	if err != nil {
		return false, 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false, 0
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		return false, 0
	}
	req := []byte{0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB}
	if _, err := conn.Write(req); err != nil {
		return false, 0
	}
	out := make([]byte, 4)
	if _, err := io.ReadFull(conn, out); err != nil {
		return false, 0
	}
	rtt := float64(time.Since(start).Microseconds()) / 1000.0
	return out[1] == 0, rtt
}

// socks5Dial returns a DialContext that tunnels through the local urnproxy.
func socks5Dial(port int) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		dstPort, err := strconv.Atoi(portStr)
		if err != nil {
			return nil, err
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			return nil, err
		}
		deadline, _ := ctx.Deadline()
		if deadline.IsZero() {
			deadline = time.Now().Add(15 * time.Second)
		}
		_ = conn.SetDeadline(deadline)
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			conn.Close()
			return nil, err
		}
		resp := make([]byte, 2)
		if _, err := io.ReadFull(conn, resp); err != nil || resp[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("urnspeed: socks greeting failed")
		}
		req := []byte{0x05, 0x01, 0x00}
		if ip := net.ParseIP(host); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				req = append(req, 0x01)
				req = append(req, v4...)
			} else {
				req = append(req, 0x04)
				req = append(req, ip.To16()...)
			}
		} else {
			if len(host) > 255 {
				conn.Close()
				return nil, fmt.Errorf("urnspeed: host too long")
			}
			req = append(req, 0x03, byte(len(host)))
			req = append(req, host...)
		}
		req = binary.BigEndian.AppendUint16(req, uint16(dstPort))
		if _, err := conn.Write(req); err != nil {
			conn.Close()
			return nil, err
		}
		head := make([]byte, 4)
		if _, err := io.ReadFull(conn, head); err != nil {
			conn.Close()
			return nil, err
		}
		if head[1] != 0 {
			conn.Close()
			return nil, fmt.Errorf("urnspeed: socks CONNECT status %d", head[1])
		}
		// Consume BND.ADDR/BND.PORT so the stream starts at the payload.
		var skip int
		switch head[3] {
		case 0x01:
			skip = 4 + 2
		case 0x04:
			skip = 16 + 2
		case 0x03:
			l := make([]byte, 1)
			if _, err := io.ReadFull(conn, l); err != nil {
				conn.Close()
				return nil, err
			}
			skip = int(l[0]) + 2
		default:
			conn.Close()
			return nil, fmt.Errorf("urnspeed: socks atyp %d", head[3])
		}
		if _, err := io.ReadFull(conn, make([]byte, skip)); err != nil {
			conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil
	}
}

// ExitQualitySocks fetches the ip-api record through the provider exit.
func ExitQualitySocks(port int) (ExitInfo, bool) {
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext:       socks5Dial(port),
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://ip-api.com/json?fields=query,countryCode,isp,org,as,mobile,proxy,hosting", nil)
	if err != nil {
		return ExitInfo{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return ExitInfo{}, false
	}
	defer resp.Body.Close()
	var out struct {
		Query       string `json:"query"`
		CountryCode string `json:"countryCode"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		Mobile      bool   `json:"mobile"`
		Proxy       bool   `json:"proxy"`
		Hosting     bool   `json:"hosting"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ExitInfo{}, false
	}
	if out.Query == "" {
		return ExitInfo{}, false
	}
	return ExitInfo{
		IP: out.Query, CountryCode: out.CountryCode, ISP: out.ISP, Org: out.Org,
		Mobile: out.Mobile, Proxy: out.Proxy, Hosting: out.Hosting,
	}, true
}

// hostingKeywords matches urn-speed.py's HOSTING_KEYWORDS.
var hostingKeywords = []string{"hosting", "datacenter", "data center", "cloud",
	"server", "colo", "vps"}

// ExitRisk reproduces exit_quality's risk arithmetic.
func ExitRisk(info ExitInfo) int {
	risk := 0
	if info.Proxy {
		risk += 45
	}
	if info.Hosting {
		risk += 25
	}
	isp := strings.ToLower(info.ISP + " " + info.Org)
	for _, kw := range hostingKeywords {
		if strings.Contains(isp, kw) {
			risk += 15
			break
		}
	}
	if info.Mobile {
		risk -= 20
	}
	if risk < 0 {
		return 0
	}
	if risk > 100 {
		return 100
	}
	return risk
}

const curlFormat = "%{time_starttransfer} %{time_total} %{size_download} %{http_code}\n"

// MeasureCurl runs the live curl command: one 200 KB warm-up plus three 8 MB
// downloads, and returns the median body-only Mbps and the bytes paid for.
func MeasureCurl(port int) (float64, int64, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	url := "https://speed.cloudflare.com/__down?bytes="
	args := []string{"-sS", "-x", fmt.Sprintf("socks5h://127.0.0.1:%d", port),
		"-o", "/dev/null", "-w", curlFormat, "--max-time", "4", url + "200000",
		"--next", "-o", "/dev/null", "-w", curlFormat, "--max-time", "8", url + "8000000",
		"--next", "-o", "/dev/null", "-w", curlFormat, "--max-time", "8", url + "8000000",
		"--next", "-o", "/dev/null", "-w", curlFormat, "--max-time", "8", url + "8000000"}
	out, err := exec.CommandContext(ctx, "curl", args...).Output()
	if err != nil {
		return 0, 0, false
	}
	return ParseCurl(string(out))
}

// ParseCurl parses the four -w lines and computes the median Mbps.
func ParseCurl(out string) (float64, int64, bool) {
	var samples []float64
	var totalBytes int64
	for idx, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 4 || parts[3] != "200" {
			continue
		}
		start, err1 := strconv.ParseFloat(parts[0], 64)
		total, err2 := strconv.ParseFloat(parts[1], 64)
		size, err3 := strconv.ParseInt(parts[2], 10, 64)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		totalBytes += size
		if idx == 0 {
			continue
		}
		body := total - start
		if body > 0 && size > 1_000_000 {
			samples = append(samples, float64(size)*8/body/1e6)
		}
	}
	if len(samples) == 0 {
		return 0, totalBytes, false
	}
	sort.Float64s(samples)
	return samples[len(samples)/2], totalBytes, true
}

type supChild struct {
	proc *supervise.Proc
	log  *os.File
}

func (c *supChild) Exited() bool {
	select {
	case <-c.proc.Done():
		return true
	default:
		return false
	}
}

func (c *supChild) Kill() error {
	err := c.proc.Stop(0)
	if c.log != nil {
		c.log.Close()
	}
	return err
}

// spawnUrnproxy is the production Spawner: Setpgid child with one log file.
func spawnUrnproxy(spec SpawnSpec) (Child, error) {
	if err := os.MkdirAll(filepath.Dir(spec.LogPath), 0o755); err != nil {
		return nil, err
	}
	log, err := os.OpenFile(spec.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	proc, err := supervise.Start(supervise.Spec{
		Name: "urnproxy",
		Args: []string{spec.Exe, "--addr", spec.Addr, "--provider-id", spec.ProviderID},
		Env:  spec.Env,
		Log:  log,
	})
	if err != nil {
		log.Close()
		return nil, err
	}
	return &supChild{proc: proc, log: log}, nil
}

func readLoadAvg() (float64, error) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return 0, fmt.Errorf("urnspeed: empty /proc/loadavg")
	}
	return strconv.ParseFloat(fields[0], 64)
}
