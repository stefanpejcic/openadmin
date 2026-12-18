package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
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
	// Busy gives a reason not to hand over to a new process right now, empty when it's fine
	Busy func() string
	// OnHandover runs once the new process serves, to stop background work it does now
	OnHandover func()
}

// Run serves until SIGINT/SIGTERM with 10s to shut down, 30s read/write and 2s idle timeouts
func Run(opts Options) error {
	active := &activeRequests{}
	srv := &http.Server{
		Addr:         fmt.Sprintf("0.0.0.0:%d", opts.Port),
		Handler:      active.wrap(opts.Handler),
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

	ln, err := listen(srv.Addr, opts.Port)
	if err != nil {
		return err
	}
	// without systemd's socket it couldn't follow us to the new process, then SIGHUP keeps ending this one like before
	hup := make(chan os.Signal, 1)
	if inherited.notify != "" {
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
	}

	errCh := make(chan error, 1)
	go func() {
		opts.Logger.Println("Server is ready. Spawning workers")
		var err error
		ready := func() { announceReady(opts.Logger) }
		if useTLS {
			err = serveTLS(srv, ln, opts.CertFile, opts.KeyFile, opts.CertSource, opts.Logger, ready)
		} else {
			ready()
			err = srv.Serve(ln)
		}
		if err != nil && err != http.ErrServerClosed {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	for {
		select {
		case err := <-errCh:
			return err
		case <-hup:
			if opts.Busy != nil {
				if why := opts.Busy(); why != "" {
					opts.Logger.Printf("not switching to the new OpenAdmin now: %s", why)
					writeHandoverErr("busy", why)
					continue
				}
			}
			pid, err := startSuccessor(ln)
			if err != nil {
				opts.Logger.Printf("switching to the new OpenAdmin failed, this one keeps running: %v", err)
				// the new one may have put its own pid there already
				announceReady(opts.Logger)
				writeHandoverErr("failed", err.Error())
				continue
			}
			signal.Stop(hup)
			started := time.Now()
			opts.Logger.Printf("new OpenAdmin runs as pid %d, finishing the requests that are still open", pid)
			if opts.OnHandover != nil {
				opts.OnHandover()
			}
			ln.pause()
			// connections we accepted just before the pause still have to send their request
			time.Sleep(time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), drainMax)
			defer cancel()
			err = srv.Shutdown(ctx)
			active.waitIdle(started, stop)
			return err
		case sig := <-stop:
			opts.Logger.Printf("worker received %s signal", sig)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(ctx)
		}
	}
}
