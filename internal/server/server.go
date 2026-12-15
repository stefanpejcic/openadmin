package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// if this exists the direct port doesn't do TLS, another proxy does, var for tests
var Disable2087PortFlagPath = "/root/disable_2087_port"

// Disable2087PortPresent reports whether Disable2087PortFlagPath exists.
func Disable2087PortPresent() bool {
	_, err := os.Stat(Disable2087PortFlagPath)
	return err == nil
}

// UseTLS reports whether TLS should be terminated directly by this process.
func UseTLS(certFile, keyFile string, disabled bool) bool {
	return !disabled && certFile != "" && keyFile != ""
}

// Options configures Run.
type Options struct {
	Port     int
	CertFile string
	KeyFile  string
	// CertSource, when set, is asked again now and then so a renewed or replaced cert is served without a restart
	CertSource CertSource
	Handler    http.Handler
	Logger     *log.Logger
}

// Run serves until SIGINT/SIGTERM with 10s to shut down, 30s read/write and 2s idle timeouts
func Run(opts Options) error {
	srv := &http.Server{
		Addr:         fmt.Sprintf("0.0.0.0:%d", opts.Port),
		Handler:      opts.Handler,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  30 * time.Second,
	}

	useTLS := UseTLS(opts.CertFile, opts.KeyFile, false)
	if useTLS {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		// HTTP/2 for page assets on one connection, Go only offers websockets over h2 with GODEBUG=http2xconnect=1 so browsers still use HTTP/1.1 for /ws/*
		srv.Protocols = new(http.Protocols)
		srv.Protocols.SetHTTP1(true)
		srv.Protocols.SetHTTP2(true)
	}

	// registered before serving, a SIGTERM that lands once the port answers would otherwise go nowhere
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)

	errCh := make(chan error, 1)
	go func() {
		opts.Logger.Println("Server is ready. Spawning workers")
		var err error
		if useTLS {
			var ln net.Listener
			if ln, err = net.Listen("tcp", srv.Addr); err == nil {
				err = serveTLS(srv, ln, opts.CertFile, opts.KeyFile, opts.CertSource, opts.Logger)
			}
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case sig := <-stop:
		opts.Logger.Printf("worker received %s signal", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
}
