// Package lifecycle runs v2 processes with hardened HTTP defaults and
// graceful shutdown on context cancellation (SIGINT/SIGTERM in main).
package lifecycle

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// SignalContext returns a context cancelled on SIGINT or SIGTERM.
func SignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

// NewHTTPServer returns an http.Server with conservative timeouts and errors routed to logger.
func NewHTTPServer(h http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

// NewBridgeTLSServer returns an http.Server hardened for direct TLS 1.3 Bridge
// WebSocket termination (MinVersion TLS 1.3, HTTP/1.1 ALPN for WS Upgrade,
// bounded header read timeout, no artificial Read/WriteTimeout on long-lived WS).
func NewBridgeTLSServer(h http.Handler, tlsCfg *tls.Config, logger *slog.Logger) *http.Server {
	var cfg *tls.Config
	if tlsCfg != nil {
		cfg = tlsCfg.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"http/1.1"}
	return &http.Server{
		Handler:           h,
		TLSConfig:         cfg,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

// ListenAndServe listens on addr and calls Serve.
func ListenAndServe(ctx context.Context, logger *slog.Logger, srv *http.Server, addr string, shutdownTimeout time.Duration) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}
	return Serve(ctx, logger, srv, ln, shutdownTimeout)
}

// ListenAndServeTLS opens a direct TLS 1.3 listener on addr using certFile and
// keyFile and serves until ctx is cancelled.
func ListenAndServeTLS(ctx context.Context, logger *slog.Logger, srv *http.Server, addr, certFile, keyFile string, shutdownTimeout time.Duration) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen tls %s: %w", addr, err)
	}
	return ServeTLS(ctx, logger, srv, ln, certFile, keyFile, shutdownTimeout)
}

// ServeTLS wraps ln with a TLS 1.3 listener loaded from certFile/keyFile and
// serves until ctx is cancelled.
func ServeTLS(ctx context.Context, logger *slog.Logger, srv *http.Server, ln net.Listener, certFile, keyFile string, shutdownTimeout time.Duration) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("load tls keypair: %w", err)
	}
	var cfg *tls.Config
	if srv.TLSConfig != nil {
		cfg = srv.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS13
	if len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"http/1.1"}
	}
	cfg.Certificates = []tls.Certificate{cert}
	tlsLn := tls.NewListener(ln, cfg)
	return Serve(ctx, logger, srv, tlsLn, shutdownTimeout)
}

// Serve serves on ln until ctx is cancelled, then drains in-flight requests for
// up to shutdownTimeout. It returns nil after a clean shutdown.
func Serve(ctx context.Context, logger *slog.Logger, srv *http.Server, ln net.Listener, shutdownTimeout time.Duration) error {
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	logger.Info("http server listening", "addr", ln.Addr().String())

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	logger.Info("shutting down http server", "timeout", shutdownTimeout.String())
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
		return fmt.Errorf("http shutdown: %w", err)
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server: %w", err)
	}
	return nil
}

// HealthHandler serves GET /healthz with a static JSON body.
func HealthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	return mux
}
