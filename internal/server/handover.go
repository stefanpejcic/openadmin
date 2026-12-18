package server

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// On SIGHUP the running OpenAdmin starts the binary that's on disk now, gives it the open port and exits once its own requests are done, so an update never drops a request or a terminal

const (
	envListenFD = "OPENADMIN_LISTEN_FD"
	envReadyFD  = "OPENADMIN_READY_FD"
	envNotify   = "OPENADMIN_NOTIFY_SOCKET"
)

// vars so tests can change them
var (
	// HandoverFile has the pid of an OpenAdmin that can hand over, opencli update checks it before sending SIGHUP
	HandoverFile = "/run/openadmin.handover"
	// HandoverErrFile says why the last handover didn't happen, "busy: ..." or "failed: ..."
	HandoverErrFile = "/run/openadmin.handover.err"

	handoverTimeout = 90 * time.Second
	// goroutines started by a request that already got its answer have no handler to wait for
	drainMin = 5 * time.Minute
	drainMax = time.Hour
)

var inherited struct {
	listener net.Listener
	ready    *os.File
	notify   string
}

// TakeHandoverEnv reads what systemd or the previous OpenAdmin left in the environment and removes it, so no command we run sees it
func TakeHandoverEnv() {
	inherited.notify = os.Getenv(envNotify)
	if inherited.notify == "" {
		inherited.notify = os.Getenv("NOTIFY_SOCKET")
	}
	if f := envFile(envListenFD, "listener"); f != nil {
		// FileListener works on its own copy of the fd
		inherited.listener, _ = net.FileListener(f)
		f.Close()
	}
	inherited.ready = envFile(envReadyFD, "ready")
	for _, k := range []string{envListenFD, envReadyFD, envNotify, "NOTIFY_SOCKET"} {
		os.Unsetenv(k)
	}
}

func envFile(key, name string) *os.File {
	fd, err := strconv.Atoi(os.Getenv(key))
	if err != nil || fd < 3 {
		return nil
	}
	syscall.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), name)
}

// listen takes the inherited port, or opens it when there's none or the port setting changed since
func listen(addr string, port int) (*pausableListener, error) {
	if ln, ok := inherited.listener.(*net.TCPListener); ok {
		inherited.listener = nil
		if a, ok := ln.Addr().(*net.TCPAddr); ok && a.Port == port {
			return newPausable(ln), nil
		}
		ln.Close()
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return newPausable(ln.(*net.TCPListener)), nil
}

// announceReady tells the previous OpenAdmin it can stop, and opencli that this one can hand over too
func announceReady(logger *log.Logger) {
	if inherited.ready != nil {
		_, _ = inherited.ready.Write([]byte("1"))
		inherited.ready.Close()
		inherited.ready = nil
	}
	if inherited.notify == "" {
		return
	}
	if err := os.WriteFile(HandoverFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
		logger.Printf("could not write %s: %v", HandoverFile, err)
	}
}

// pausableListener can stop accepting without closing, so connections it already took still get served
type pausableListener struct {
	*net.TCPListener
	paused atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func newPausable(ln *net.TCPListener) *pausableListener {
	return &pausableListener{TCPListener: ln, closed: make(chan struct{})}
}

func (l *pausableListener) Accept() (net.Conn, error) {
	c, err := l.TCPListener.Accept()
	if err != nil && l.paused.Load() {
		<-l.closed
		return nil, net.ErrClosed
	}
	return c, err
}

func (l *pausableListener) pause() {
	l.paused.Store(true)
	_ = l.SetDeadline(time.Now())
}

func (l *pausableListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.TCPListener.Close()
}

// startSuccessor runs the binary on disk with our port and waits until it serves, on any error we just keep running
func startSuccessor(ln *pausableListener) (int, error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, err
	}
	raw, err := ln.SyscallConn()
	if err != nil {
		return 0, err
	}
	// a raw dup, ln.File() can flip the shared socket to blocking and then our own accept can't be stopped
	lfd, dupErr := -1, error(nil)
	syscall.ForkLock.RLock()
	if err = raw.Control(func(fd uintptr) { lfd, dupErr = syscall.Dup(int(fd)) }); err == nil {
		err = dupErr
	}
	if err == nil {
		syscall.CloseOnExec(lfd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return 0, err
	}
	defer syscall.Close(lfd)

	r, w, err := os.Pipe()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	env := append(os.Environ(), envListenFD+"=3", envReadyFD+"=4", envNotify+"="+inherited.notify)
	pid, err := syscall.ForkExec(exe, os.Args, &syscall.ProcAttr{Env: env, Files: []uintptr{0, 1, 2, uintptr(lfd), w.Fd()}})
	w.Close()
	if err != nil {
		return 0, err
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return 0, err
	}
	// reaped here if it dies while we're still around
	go proc.Wait()

	_ = r.SetReadDeadline(time.Now().Add(handoverTimeout))
	if n, err := r.Read(make([]byte, 1)); n != 1 {
		_ = proc.Kill()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, fmt.Errorf("the new OpenAdmin did not start within %s", handoverTimeout)
		}
		return 0, errors.New("the new OpenAdmin exited while starting")
	}
	if err := notifyMainPID(pid); err != nil {
		_ = proc.Kill()
		return 0, fmt.Errorf("could not tell systemd about the new process: %w", err)
	}
	return pid, nil
}

// systemd takes this from us because the unit has NotifyAccess=main
func notifyMainPID(pid int) error {
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: inherited.notify, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = fmt.Fprintf(c, "MAINPID=%d\n", pid)
	return err
}

func writeHandoverErr(kind, msg string) {
	_ = os.WriteFile(HandoverErrFile, []byte(kind+": "+strings.ReplaceAll(msg, "\n", " ")+"\n"), 0o644)
}

// activeRequests counts running handlers, Shutdown alone doesn't wait for websockets
type activeRequests struct{ n atomic.Int64 }

func (a *activeRequests) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.n.Add(1)
		defer a.n.Add(-1)
		next.ServeHTTP(w, r)
	})
}

// waitIdle blocks until every request is done, at least drainMin and at most drainMax
func (a *activeRequests) waitIdle(started time.Time, stop <-chan os.Signal) {
	for {
		age := time.Since(started)
		if age >= drainMax || (age >= drainMin && a.n.Load() == 0) {
			return
		}
		select {
		case <-stop:
			return
		case <-time.After(min(time.Second, drainMin/10+time.Millisecond)):
		}
	}
}
