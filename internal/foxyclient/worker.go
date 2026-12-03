package foxyclient

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
)

// Main is the `ppc foxy-backend` entry point. It returns the process exit
// code: 0 on a clean signal shutdown, 1 on auth/renewal/listen failure, 2 on
// a configuration error.
func Main(args []string) int {
	fs, cfg := FlagSet(os.Stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	logger := log.New(os.Stderr, "", log.LstdFlags)
	if err := cfg.normalize(); err != nil {
		fmt.Fprintf(os.Stderr, "foxy-backend: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := Run(ctx, *cfg, logger); err != nil {
		if errors.Is(err, context.Canceled) {
			return 0
		}
		logger.Printf("fatal: %v", err)
		return 1
	}
	return 0
}

// Run executes one worker until ctx is cancelled or a fatal condition occurs.
func Run(ctx context.Context, cfg Config, logger *log.Logger) error {
	if err := cfg.normalize(); err != nil {
		return err
	}
	if cfg.SessionToken == "" {
		return fmt.Errorf("--session-token is required")
	}
	cp, err := newControlPlane(cfg)
	if err != nil {
		return err
	}

	var countries []country
	if cfg.Proxy == "" {
		countries, err = cp.fetchServerList(ctx)
		if err != nil {
			return err
		}
	}
	var store *proxyStateStore
	if cfg.ProxyStateFile != "" {
		store = &proxyStateStore{path: cfg.ProxyStateFile}
	}
	candidate, selectedFromState, err := resolveProxy(countries, cfg.Proxy, cfg.Country, store)
	if err != nil {
		return err
	}
	logger.Printf("selected upstream proxy %s (%s)", candidate.authority(), countryLabel(candidate))

	ctrl := &controller{
		cfg:    cfg,
		cp:     cp,
		logger: logger,
		status: newStatusWriter(cfg.StatusFile),
		cand:   candidate,
	}
	if err := ctrl.authenticateInitial(ctx); err != nil {
		return err
	}
	pool, err := ctrl.start(ctx)
	if err != nil {
		if selectedFromState && store != nil {
			failures, cleared := store.recordFailure()
			if cleared {
				logger.Printf("persisted proxy failed repeatedly; selection cleared for next restart (proxy=%s, failures=%d)", candidate.authority(), failures)
			} else {
				logger.Printf("persisted proxy failed to establish; retaining selection until failure threshold (proxy=%s, failures=%d, threshold=3)", candidate.authority(), failures)
			}
		}
		return err
	}
	defer ctrl.close()

	if _, _, err := ListenParts(cfg.Listen); err != nil {
		return err
	}
	server, err := newSocksServer(cfg.Listen, pool, cfg.MaxConns, cfg.IdleTimeout, logger)
	if err != nil {
		return err
	}
	defer server.close()
	go server.serve()
	logger.Printf("SOCKS5 proxy listening on %s", cfg.Listen)

	fatal := make(chan error, 1)
	go func() {
		if err := ctrl.renewalLoop(ctx); err != nil {
			fatal <- err
		}
	}()
	go ctrl.quotaMonitorLoop(ctx)

	select {
	case <-ctx.Done():
		return nil
	case err := <-fatal:
		return err
	}
}

func countryLabel(c proxyCandidate) string {
	if c.CountryCode != "" {
		return c.CountryCode
	}
	return "explicit"
}
