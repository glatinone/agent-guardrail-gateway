// Command gateway runs the agent guardrail gateway: data path on GATEWAY_LISTEN, admin on GATEWAY_ADMIN_LISTEN.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/policy"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/server"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	// Operational logs go to stderr so stdout stays clean JSON Lines for the audit mirror.
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("gateway stopped", "err", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	host, _ := os.Hostname()
	cfg := server.Config{
		PolicyPath: env("GATEWAY_POLICY", "/etc/guardrail/policy.yaml"),
		AdminToken: os.Getenv("GATEWAY_ADMIN_TOKEN"),
		JWTSecret:  os.Getenv("GATEWAY_JWT_SECRET"),
		JWKSURL:    os.Getenv("GATEWAY_JWKS_URL"),
		Chain:      env("GATEWAY_CHAIN", host),
		Stdout:     os.Stdout,
		Log:        log,
	}
	if cfg.AdminToken == "" {
		log.Warn("GATEWAY_ADMIN_TOKEN is empty: admin API will refuse every request")
	}
	p, err := policy.Load(cfg.PolicyPath)
	if err != nil {
		return err
	}
	g, err := server.New(p, cfg)
	if err != nil {
		return err
	}
	defer g.Close()

	mk := func(addr string, h http.Handler) *http.Server {
		return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 150 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	}
	servers := []*http.Server{mk(env("GATEWAY_LISTEN", ":8080"), g.Data), mk(env("GATEWAY_ADMIN_LISTEN", ":8090"), g.Admin)}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		go func(s *http.Server) {
			log.Info("listening", "addr", s.Addr)
			if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}(s)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	for {
		select {
		case err := <-errc:
			return err
		case s := <-sig:
			if s == syscall.SIGHUP {
				if err := g.Reload(); err != nil {
					log.Error("policy reload rejected, keeping current policy", "err", err.Error())
				} else {
					log.Info("policy reloaded", "path", cfg.PolicyPath)
				}
				continue
			}
			log.Info("shutting down", "signal", s.String())
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			for _, srv := range servers {
				srv.Shutdown(ctx)
			}
			return nil
		}
	}
}
