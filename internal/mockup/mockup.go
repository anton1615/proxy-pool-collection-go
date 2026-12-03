// Package mockup stands in for every pool upstream in the demo stack.
// Ported from docker/mock_upstream.py.
package mockup

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

var demoNodes = []string{"vpn-a", "vpn-b", "vpn-c"}

// Handler returns the mock routes.
func Handler() http.Handler {
	mux := http.NewServeMux()
	serve := func(w http.ResponseWriter, body string, ctype string) {
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(body))
	}
	jsonBody := func(w http.ResponseWriter, v any) {
		data, _ := json.Marshal(v)
		serve(w, string(data), "application/json")
	}
	route := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			jsonBody(w, map[string]any{"count": 0, "clients": map[string]any{}})
		case "/nodes":
			jsonBody(w, map[string]any{"count": len(demoNodes), "nodes": demoNodes})
		case "/providers/proxies/hub":
			jsonBody(w, map[string]any{"proxies": []any{}})
		default:
			serve(w, "<!doctype html><meta charset=utf-8>"+
				"<title>Proxy Pool demo</title>"+
				"<p>Mock upstream — no real pool connected.</p>", "text/html; charset=utf-8")
		}
	}
	mux.HandleFunc("/", route)
	return mux
}

// Run serves the mock on 0.0.0.0:port.
func Run(port int) error {
	if port == 0 {
		port = 8080
	}
	fmt.Fprintf(os.Stderr, "mock upstream on http://0.0.0.0:%d\n", port)
	srv := &http.Server{Addr: net.JoinHostPort("0.0.0.0", strconv.Itoa(port)),
		Handler: Handler(), ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}
