package foxyclient

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

const proxyPassRenewLead = 120 * time.Second

// Package vars so the renewal/quota cadence is testable without waiting the
// production two-minute budget.
var (
	proxyPassRetryDelay   = 30 * time.Second
	proxyPassRenewTimeout = 120 * time.Second
	quotaCheckInterval    = 15 * time.Minute
)

type controller struct {
	cfg    Config
	cp     *controlPlane
	logger *log.Logger
	status *statusWriter
	cand   proxyCandidate

	pool *sessionPool

	authMu  sync.Mutex
	auth    *tokenResponse
	tokenMu sync.Mutex
	tokens  *sessionTokenPool

	passMu sync.Mutex
	pass   *proxyPass

	stateMu   sync.Mutex
	accepting bool
	reason    string
}

func (c *controller) setState(accepting bool, reason string) {
	c.stateMu.Lock()
	c.accepting = accepting
	c.reason = reason
	c.stateMu.Unlock()
}

func (c *controller) state() (bool, string) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.accepting, c.reason
}

func (c *controller) accessToken() string {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	return c.auth.AccessToken
}

func (c *controller) setAuth(t *tokenResponse) {
	c.authMu.Lock()
	c.auth = t
	c.authMu.Unlock()
}

func (c *controller) currentPass() *proxyPass {
	c.passMu.Lock()
	defer c.passMu.Unlock()
	return c.pass
}

func (c *controller) setPass(p *proxyPass) {
	c.passMu.Lock()
	c.pass = p
	c.passMu.Unlock()
}

// rotateSessionToken advances through the token pool, exchanging each
// remaining token and silently skipping any Firefox Accounts rejects, until
// one succeeds or the pool is exhausted.
func (c *controller) rotateSessionToken(ctx context.Context) bool {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if c.tokens == nil {
		return false
	}
	for {
		next := c.tokens.rotate()
		if next == "" {
			return false
		}
		tr, err := c.cp.oauthToken(ctx, next)
		if err != nil {
			var fxaErr *FxaError
			if !errors.As(err, &fxaErr) {
				c.logger.Printf("session token exchange failed: %v", err)
				return false
			}
			c.logger.Printf("session token rejected by Firefox Accounts; trying next token: %v", err)
			continue
		}
		c.setAuth(tr)
		return true
	}
}

func (c *controller) authenticateInitial(ctx context.Context) error {
	pool, err := loadSessionTokenPool(c.cfg.SessionToken)
	if err != nil {
		token := strings.TrimSpace(c.cfg.SessionToken)
		if token == "" {
			return fmt.Errorf("--session-token is required")
		}
		tr, oerr := c.cp.oauthToken(ctx, token)
		if oerr != nil {
			return oerr
		}
		c.setAuth(tr)
		return nil
	}
	c.tokens = pool
	for {
		tr, err := c.cp.oauthToken(ctx, pool.current())
		if err == nil {
			c.setAuth(tr)
			return nil
		}
		var fxaErr *FxaError
		if !errors.As(err, &fxaErr) {
			return err
		}
		c.logger.Printf("session token rejected by Firefox Accounts; trying next token: %v", err)
		if pool.rotate() == "" {
			return fmt.Errorf("no usable session token in %s: %w", c.cfg.SessionToken, err)
		}
	}
}

// acquireUsablePass mirrors acquireUsablePass/acquireInitialPass: a 401/403
// is recovered by activating the Guardian entitlement and retrying once; if
// the token is still unusable, rotation continues through the pool until a
// usable pass is found.
func (c *controller) acquireUsablePass(ctx context.Context) (*proxyPass, error) {
	for {
		token := c.accessToken()
		pass, err := c.cp.fetchProxyPass(ctx, c.cfg.Guardian, token)
		if err == nil {
			return pass, nil
		}
		if errors.Is(err, errTokenInvalid) {
			c.logger.Printf("access token invalid, activating guardian entitlement and retrying")
			if _, aerr := c.cp.activateGuardian(ctx, c.cfg.Guardian, token); aerr != nil {
				if !errors.Is(aerr, errTokenInvalid) {
					return nil, aerr
				}
			} else {
				pass, err = c.cp.fetchProxyPass(ctx, c.cfg.Guardian, token)
				if err == nil {
					return pass, nil
				}
			}
			if !errors.Is(err, errTokenInvalid) && !errors.Is(err, errQuotaExceeded) {
				return nil, err
			}
			if !c.rotateSessionToken(ctx) {
				return nil, err
			}
			c.logger.Printf("session token rejected by guardian, rotated to next session token")
			continue
		}
		if errors.Is(err, errQuotaExceeded) {
			if !c.rotateSessionToken(ctx) {
				return nil, err
			}
			c.logger.Printf("quota exceeded, rotated to next session token")
			continue
		}
		return nil, err
	}
}

func (c *controller) start(ctx context.Context) (*sessionPool, error) {
	pass, err := c.acquireUsablePass(ctx)
	if err != nil {
		return nil, err
	}
	c.setPass(pass)

	candidate := c.candidate()
	factory := func() (upstreamSession, error) {
		return newWorkerSession(c.cfg, candidate, c.currentPass().RawToken)
	}
	pool := newSessionPool(c.cfg.UpstreamConns, factory)
	if err := pool.start(); err != nil {
		return nil, err
	}
	c.pool = pool
	c.setState(true, "ok")
	if err := c.status.write(pass, true, "ok"); err != nil {
		c.logger.Printf("status file write failed: %v", err)
	}
	return pool, nil
}

func (c *controller) candidate() proxyCandidate { return c.cand }

func (c *controller) renewalLoop(ctx context.Context) error {
	for {
		pass := c.currentPass()
		delay := time.Until(pass.expiresAt()) - proxyPassRenewLead
		if delay > 0 {
			if !sleepCtx(ctx, delay) {
				return nil
			}
		}
		renewed := false
		deadline := time.Now().Add(proxyPassRenewTimeout)
		for time.Now().Before(deadline) {
			next, err := c.acquireUsablePass(ctx)
			if err == nil {
				c.setPass(next)
				if c.pool != nil {
					c.pool.UpdateToken(next.RawToken)
				}
				c.setState(true, "ok")
				renewed = true
				break
			}
			if errors.Is(err, errQuotaExceeded) || errors.Is(err, errTokenInvalid) {
				c.logger.Printf("proxy pass renewal blocked, no usable session token available: %v", err)
				c.setState(false, "renewal failing: "+err.Error())
			} else {
				c.logger.Printf("proxy pass renewal failed, retrying: %v", err)
				c.setState(c.acceptingState(), "renewal failing: "+err.Error())
			}
			if werr := c.status.write(c.currentPass(), c.acceptingState(), c.reasonState()); werr != nil {
				c.logger.Printf("status file write failed: %v", werr)
			}
			if !sleepCtx(ctx, proxyPassRetryDelay) {
				return nil
			}
		}
		if !renewed {
			return fmt.Errorf("proxy pass renewal blocked for %s, exiting for supervisor restart", proxyPassRenewTimeout)
		}
		if err := c.status.write(c.currentPass(), c.acceptingState(), c.reasonState()); err != nil {
			c.logger.Printf("status file write failed: %v", err)
		}
	}
}

func (c *controller) acceptingState() bool {
	accepting, _ := c.state()
	return accepting
}

func (c *controller) reasonState() string {
	_, reason := c.state()
	return reason
}

func (c *controller) quotaMonitorLoop(ctx context.Context) {
	ticker := time.NewTicker(quotaCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		ent, err := c.cp.fetchUserInfo(ctx, c.cfg.Guardian, c.accessToken())
		if err != nil {
			c.logger.Printf("quota monitor check failed (non-fatal): %v", err)
			continue
		}
		if !ent.LimitedBandwidth {
			continue
		}
		if !c.rotateSessionToken(ctx) {
			continue
		}
		c.logger.Printf("quota exhausted, rotated session token")
		pass, err := c.acquireUsablePass(ctx)
		if err != nil {
			c.logger.Printf("quota monitor pass refresh failed (non-fatal): %v", err)
			continue
		}
		c.setPass(pass)
		if c.pool != nil {
			c.pool.UpdateToken(pass.RawToken)
		}
	}
}

func (c *controller) close() {
	if c.pool != nil {
		_ = c.pool.Close()
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
