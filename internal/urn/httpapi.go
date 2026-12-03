package urn

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

//go:embed ui.html
var uiHTML string

type apiServer struct {
	srv  *http.Server
	addr string
	ln   net.Listener
}

func (m *manager) startAPI() (*apiServer, error) {
	host := m.opts.APIBindHost
	if host == "" {
		host = m.opts.BindHost
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(m.opts.APIPort)))
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: m.httpHandler()}
	go func() { _ = srv.Serve(ln) }()
	return &apiServer{srv: srv, addr: ln.Addr().String(), ln: ln}, nil
}

func (s *apiServer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.srv.Shutdown(ctx)
	_ = s.ln.Close()
}

func (m *manager) httpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cw := &countingWriter{ResponseWriter: w}
		m.dispatch(cw, r)
		m.logf("http \"%s %s %s\" %d %d", r.Method, r.RequestURI, r.Proto, cw.status, cw.size)
	})
}

type countingWriter struct {
	http.ResponseWriter
	status int
	size   int
}

func (c *countingWriter) WriteHeader(code int) {
	if c.status == 0 {
		c.status = code
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	n, err := c.ResponseWriter.Write(p)
	c.size += n
	return n, err
}

func firstValues(values map[string][]string) map[string]string {
	out := make(map[string]string, len(values))
	for key, list := range values {
		for _, v := range list {
			if v != "" {
				out[key] = v
				break
			}
		}
	}
	return out
}

func (m *manager) dispatch(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodDelete:
	default:
		m.python501(w, r.Method)
		return
	}
	path := r.URL.EscapedPath()
	token := m.opts.UIToken
	viaToken := false
	if token != "" {
		root := "/" + token
		if path == root {
			m.respond(w, http.StatusFound, "text/plain", "", map[string]string{"Location": root + "/"})
			return
		}
		if strings.HasPrefix(path, root+"/") {
			path = path[len(root):]
			viaToken = true
		}
	}
	one := firstValues(r.URL.Query())
	if path == "/" && m.opts.Profile != ProfileRoar {
		if token != "" && !viaToken {
			m.notFound(w)
			return
		}
		m.respond(w, http.StatusOK, "text/html; charset=utf-8", uiHTML, nil)
		return
	}
	if path == "/ui-state" && m.opts.Profile != ProfileRoar {
		m.respondStatus(w)
		return
	}
	if path == "/cooldown" && m.opts.Profile != ProfileRoar {
		m.handleCooldown(w, one)
		return
	}
	switch path {
	case "/register":
		m.handleRegister(w, one)
	case "/delete":
		m.handleDelete(w, one)
	case "/sub":
		m.respond(w, http.StatusOK, "text/yaml", m.subscription(strings.TrimSpace(one["uid"])), nil)
	case "/locations":
		m.handleLocations(w, r)
	case "/providers":
		m.handleProviders(w, r, one)
	case "/status":
		m.respondStatus(w)
	case "/country":
		m.handleCountry(w, one)
	case "/rotate":
		m.handleRotate(w, one)
	default:
		m.notFound(w)
	}
}

func (m *manager) respond(w http.ResponseWriter, code int, ctype, body string, headers map[string]string) {
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Cache-Control", "no-store")
	for key, value := range headers {
		h.Set(key, value)
	}
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

func (m *manager) notFound(w http.ResponseWriter) {
	m.respond(w, http.StatusNotFound, "text/plain", "not found\n", nil)
}

func (m *manager) badRequest(w http.ResponseWriter, body string) {
	m.respond(w, http.StatusBadRequest, "text/plain", body, nil)
}

func (m *manager) serverError(w http.ResponseWriter, err error) {
	m.respond(w, http.StatusInternalServerError, "text/plain", err.Error()+"\n", nil)
}

func (m *manager) respondJSON(w http.ResponseWriter, code int, v any) {
	body, err := marshalIndent(v)
	if err != nil {
		m.serverError(w, err)
		return
	}
	m.respond(w, code, "application/json", string(body), nil)
}

func marshalIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

type instanceResponse struct {
	instanceView
	Warning string `json:"warning,omitempty"`
}

func (m *manager) handleRegister(w http.ResponseWriter, one map[string]string) {
	uid := strings.TrimSpace(one["uid"])
	if uid == "" {
		m.badRequest(w, "uid is required\n")
		return
	}
	unlock := m.lockUID(uid)
	defer unlock()
	if inst := m.getInstance(uid); inst != nil {
		m.respondJSON(w, http.StatusOK, instanceResponse{instanceView: m.viewOf(inst)})
		return
	}
	warning := ""
	proxy := one["proxy"]
	if proxy == "" {
		cooldowns, _ := m.st.cooldowns(uid, m.nowFloat())
		if len(cooldowns) > 0 {
			pid, warn, err := m.pickProvider(uid, "")
			if err != nil {
				m.serverError(w, err)
				return
			}
			proxy = pid
			warning = warn
			if proxy == "" {
				warning = "cooldown_ignored"
			}
		}
	}
	country := one["country"]
	if country == "" {
		country = DefaultCountry
	}
	inst, err := m.createInstance(uid, country, proxy)
	if err != nil {
		m.serverError(w, err)
		return
	}
	m.respondJSON(w, http.StatusOK, instanceResponse{instanceView: m.viewOf(inst), Warning: warning})
}

func (m *manager) handleDelete(w http.ResponseWriter, one map[string]string) {
	uid := strings.TrimSpace(one["uid"])
	if uid == "" {
		m.badRequest(w, "uid is required\n")
		return
	}
	unlock := m.lockUID(uid)
	defer unlock()
	ok, err := m.deleteInstance(uid)
	if err != nil {
		m.serverError(w, err)
		return
	}
	code := http.StatusOK
	if !ok {
		code = http.StatusNotFound
	}
	body := `{"deleted": false}`
	if ok {
		body = `{"deleted": true}`
	}
	m.respond(w, code, "application/json", body, nil)
}

type locationOut struct {
	Name      string `json:"name"`
	Code      string `json:"code"`
	Type      string `json:"type"`
	Providers int64  `json:"providers"`
}

func (m *manager) handleLocations(w http.ResponseWriter, r *http.Request) {
	locations, err := m.locationList(r.Context())
	if err != nil {
		m.respond(w, http.StatusInternalServerError, "text/plain",
			fmt.Sprintf("locations unavailable: %v\n", err), nil)
		return
	}
	out := make([]locationOut, 0, len(locations))
	for _, l := range locations {
		out = append(out, locationOut{Name: l.Name, Code: l.CountryCode, Type: l.Type, Providers: l.Providers})
	}
	m.respondJSON(w, http.StatusOK, out)
}

func (m *manager) handleProviders(w http.ResponseWriter, r *http.Request, one map[string]string) {
	country := one["country"]
	if country == "" {
		country = "us"
	}
	limit := 600
	if raw := one["limit"]; raw != "" {
		parsed, err := pyAtoi(raw)
		if err != nil {
			m.serverError(w, err)
			return
		}
		limit = parsed
	}
	providers, err := m.providerList(r.Context(), country, limit, providerCacheSeconds*time.Second)
	if err != nil {
		m.respond(w, http.StatusInternalServerError, "text/plain",
			fmt.Sprintf("providers unavailable: %v\n", err), nil)
		return
	}
	out := make([]providerOut, 0, len(providers))
	for _, p := range providers {
		out = append(out, providerOut{ID: p.ID, Tier: p.Tier, BPS: p.BPS, City: p.City, Region: p.Region})
	}
	body, err := marshalCompact(out)
	if err != nil {
		m.serverError(w, err)
		return
	}
	m.respond(w, http.StatusOK, "application/json", string(body), nil)
}

func (m *manager) respondStatus(w http.ResponseWriter) {
	status, err := m.status()
	if err != nil {
		m.serverError(w, err)
		return
	}
	m.respondJSON(w, http.StatusOK, status)
}

func (m *manager) handleCountry(w http.ResponseWriter, one map[string]string) {
	uid := strings.TrimSpace(one["uid"])
	if uid == "" {
		m.badRequest(w, "uid is required\n")
		return
	}
	unlock := m.lockUID(uid)
	defer unlock()
	inst := m.getInstance(uid)
	if inst == nil {
		m.respond(w, http.StatusNotFound, "text/plain", "no such client\n", nil)
		return
	}
	proxy := one["proxy"]
	country := one["country"]
	if country == "" && proxy == "" {
		country = DefaultCountry
	}
	if proxy == "" && m.opts.Profile != ProfileRoar {
		if cooldowns, _ := m.st.cooldowns(uid, m.nowFloat()); len(cooldowns) > 0 {
			pid, _, err := m.pickProvider(uid, "")
			if err != nil {
				m.serverError(w, err)
				return
			}
			if pid != "" {
				country, proxy = "", pid
			}
		}
	}
	ok, err := m.rotateUpstreamLocked(inst, country, proxy, true)
	if err != nil {
		if errors.Is(err, errCountryProxyExclusive) {
			m.badRequest(w, err.Error()+"\n")
			return
		}
		m.serverError(w, err)
		return
	}
	if !ok {
		m.respond(w, http.StatusNotFound, "text/plain", "no such client\n", nil)
		return
	}
	m.respondJSON(w, http.StatusOK, m.viewOf(inst))
}

func (m *manager) handleRotate(w http.ResponseWriter, one map[string]string) {
	uid := strings.TrimSpace(one["uid"])
	if uid == "" {
		m.badRequest(w, "uid is required\n")
		return
	}
	unlock := m.lockUID(uid)
	defer unlock()
	inst := m.getInstance(uid)
	if inst == nil {
		m.respond(w, http.StatusNotFound, "text/plain", "no such client\n", nil)
		return
	}
	roar := m.opts.Profile == ProfileRoar
	scope := one["scope"]
	if !roar && scope != "" && scope != "global" {
		m.badRequest(w, "scope must be global\n")
		return
	}
	m.mu.Lock()
	origCountry, origProxy := inst.Country, inst.Proxy
	m.mu.Unlock()
	prevID := origProxy
	prevIP := m.providerExitIP(prevID)
	ok := false
	warning := ""
	for range 3 {
		pid, warn, err := m.pickProvider(uid, scope)
		if err != nil {
			m.serverError(w, err)
			return
		}
		if warn != "" {
			warning = warn
		}
		if pid == "" {
			continue
		}
		rotated, err := m.rotateUpstreamLocked(inst, "", pid, false)
		if err != nil {
			m.serverError(w, err)
			return
		}
		if !rotated {
			continue
		}
		if m.exitAlive(inst) {
			ok = true
			break
		}
	}
	if !ok {
		country, proxy := origCountry, origProxy
		if !roar && proxy == "" {
			if cooldowns, _ := m.st.cooldowns(uid, m.nowFloat()); len(cooldowns) > 0 {
				pid, _, err := m.pickProvider(uid, "")
				if err != nil {
					m.serverError(w, err)
					return
				}
				if pid != "" {
					country, proxy = "", pid
				}
			}
		}
		rotated, err := m.rotateUpstreamLocked(inst, country, proxy, false)
		if err != nil {
			m.serverError(w, err)
			return
		}
		ok = rotated
	}
	resp := instanceResponse{instanceView: m.viewOf(inst)}
	if !roar {
		var newIP string
		m.mu.Lock()
		currentProxy := inst.Proxy
		m.mu.Unlock()
		if currentProxy != "" && currentProxy != prevID {
			newIP = m.providerExitIP(currentProxy)
		}
		unchanged := currentProxy == prevID || (prevIP != "" && newIP == prevIP)
		var warns []string
		if warning != "" {
			warns = append(warns, warning)
		}
		if unchanged {
			warns = append(warns, "unchanged")
		}
		resp.Warning = strings.Join(warns, ",")
	}
	code := http.StatusOK
	if !ok {
		code = http.StatusInternalServerError
	}
	m.respondJSON(w, code, resp)
}

type cooldownResponse struct {
	UID    string  `json:"uid"`
	Target string  `json:"target"`
	Until  float64 `json:"until"`
	CIDR   *int    `json:"cidr"`
}

func (m *manager) handleCooldown(w http.ResponseWriter, one map[string]string) {
	uid := strings.TrimSpace(one["uid"])
	if uid == "" {
		m.badRequest(w, "uid is required\n")
		return
	}
	mode := one["mode"]
	if mode != "short" && mode != "long" {
		m.badRequest(w, "mode must be short or long\n")
		return
	}
	var cidr *int
	if raw, ok := one["cidr"]; ok && raw != "" {
		value, err := pyAtoi(raw)
		if err != nil || value < 1 || value > 32 {
			m.badRequest(w, "cidr must be 1..32\n")
			return
		}
		cidr = &value
	}
	target := strings.TrimSpace(one["target"])
	inst := m.getInstance(uid)
	if inst == nil {
		row, err := m.st.instance(uid)
		if err != nil {
			m.serverError(w, err)
			return
		}
		inst = row
	}
	if target == "" {
		if inst == nil {
			m.respond(w, http.StatusNotFound, "text/plain", "no such client\n", nil)
			return
		}
		m.mu.Lock()
		proxy := inst.Proxy
		m.mu.Unlock()
		if proxy == "" {
			m.badRequest(w, "target is required for a country-placed uid\n")
			return
		}
		target = m.providerExitIP(proxy)
		if target == "" {
			target = proxy
		}
	}
	ip := ""
	if addr, err := netip.ParseAddr(target); err == nil {
		ip = addr.String()
	} else {
		ip = m.providerExitIP(target)
	}
	until := m.nowFloat() + 3600
	if mode == "long" {
		until = m.nowFloat() + 86400
	}
	var ipPtr *string
	var prefixPtr *int
	if ip != "" {
		ipPtr = &ip
		prefixPtr = cidr
	}
	if err := m.st.putCooldown(uid, target, ipPtr, prefixPtr, until, m.nowFloat()); err != nil {
		m.serverError(w, err)
		return
	}
	m.respondJSON(w, http.StatusOK, cooldownResponse{UID: uid, Target: target, Until: until, CIDR: prefixPtr})
}

// pyAtoi matches Python int(str) for the inputs the API accepts, including its
// ValueError text.
func pyAtoi(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	value, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid literal for int() with base 10: '%s'", raw)
	}
	return value, nil
}

func (m *manager) python501(w http.ResponseWriter, method string) {
	body := fmt.Sprintf(`<!DOCTYPE HTML>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Error response</title>
</head>
<body>
<h1>Error response</h1>
<p>Error code: 501</p>
<p>Message: Unsupported method (%s).</p>
<p>Error code explanation: 501 - Server does not support this operation.</p>
</body>
</html>
`, "'"+method+"'")
	h := w.Header()
	h.Set("Content-Type", "text/html;charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("Connection", "close")
	w.WriteHeader(http.StatusNotImplemented)
	_, _ = io.WriteString(w, body)
}
