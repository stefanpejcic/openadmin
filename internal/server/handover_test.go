package server

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestHandoverHelper isn't a test, it's the server process TestHandover starts
func TestHandoverHelper(t *testing.T) {
	dir := os.Getenv("HANDOVER_TEST_DIR")
	if dir == "" {
		t.Skip("only runs as a child process")
	}
	HandoverFile = filepath.Join(dir, "handover")
	HandoverErrFile = filepath.Join(dir, "handover.err")
	drainMin = 100 * time.Millisecond
	TakeHandoverEnv()
	if os.Getenv("NOTIFY_SOCKET") != "" || os.Getenv(envNotify) != "" {
		t.Fatal("systemd's socket leaks to commands we run")
	}
	if _, err := os.Stat(filepath.Join(dir, "broken")); err == nil {
		os.Exit(3)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/pid", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, os.Getpid()) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		fmt.Fprint(w, os.Getpid())
	})
	// like the web terminal, Shutdown knows nothing about it
	mux.HandleFunc("/hijack", func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		for {
			line, err := rw.ReadString('\n')
			if err != nil {
				return
			}
			fmt.Fprintf(c, "%d %s", os.Getpid(), line)
		}
	})
	port, _ := strconv.Atoi(os.Getenv("HANDOVER_TEST_PORT"))
	err := Run(Options{Port: port, Handler: mux, Logger: log.New(io.Discard, "", 0), Busy: func() string {
		if _, err := os.Stat(filepath.Join(dir, "busy")); err == nil {
			return "testing"
		}
		return ""
	}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHandover(t *testing.T) {
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	sock := filepath.Join(dir, "notify")
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer notify.Close()

	cmd := exec.Command(os.Args[0], "-test.run=^TestHandoverHelper$")
	cmd.Env = append(os.Environ(), "HANDOVER_TEST_DIR="+dir, "HANDOVER_TEST_PORT="+strconv.Itoa(port), "NOTIFY_SOCKET="+sock)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	old := cmd.Process.Pid
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer cmd.Process.Kill()

	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	waitForHTTP(t, base+"/pid")
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 20 * time.Second}
	get := func(path string) (string, error) {
		resp, err := client.Get(base + path)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	waitErr := func(want string) {
		t.Helper()
		f := filepath.Join(dir, "handover.err")
		for i := 0; i < 100; i++ {
			if b, _ := os.ReadFile(f); strings.HasPrefix(string(b), want) {
				os.Remove(f)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("no %q in %s", want, f)
	}

	// a new binary that can't start, and a busy server, both leave the old one serving
	for flag, want := range map[string]string{"broken": "failed: ", "busy": "busy: testing"} {
		os.WriteFile(filepath.Join(dir, flag), nil, 0o644)
		syscall.Kill(old, syscall.SIGHUP)
		waitErr(want)
		os.Remove(filepath.Join(dir, flag))
		if got, err := get("/pid"); err != nil || got != strconv.Itoa(old) {
			t.Fatalf("%s: old process should still answer, got %q %v", flag, got, err)
		}
	}

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "GET /hijack HTTP/1.1\r\nHost: x\r\n\r\n")
	echo := func() string {
		fmt.Fprint(conn, "hi\n")
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 64)
		n, _ := conn.Read(b)
		return string(b[:n])
	}
	want := fmt.Sprintf("%d hi\n", old)
	if got := echo(); got != want {
		t.Fatalf("terminal before handover: %q", got)
	}
	slow := make(chan string, 1)
	go func() {
		got, err := get("/slow")
		slow <- fmt.Sprint(got, err)
	}()
	time.Sleep(200 * time.Millisecond)

	// keep requests coming through the whole switch, none may fail
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := get("/pid"); err != nil {
					t.Errorf("request failed during handover: %v", err)
					return
				}
			}
		}()
	}
	syscall.Kill(old, syscall.SIGHUP)
	notify.SetReadDeadline(time.Now().Add(20 * time.Second))
	buf := make([]byte, 100)
	n, err := notify.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(string(buf[:n]), "MAINPID=")))
	if pid == 0 || pid == old {
		t.Fatalf("systemd got %q", buf[:n])
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	time.Sleep(2500 * time.Millisecond)
	close(stop)
	wg.Wait()

	if got, _ := get("/pid"); got != strconv.Itoa(pid) {
		t.Fatalf("new requests should reach %d, got %s", pid, got)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "handover")); strings.TrimSpace(string(b)) != strconv.Itoa(pid) {
		t.Fatalf("handover file has %q", b)
	}
	if got := <-slow; got != strconv.Itoa(old)+"<nil>" {
		t.Fatalf("open request was cut: %s", got)
	}
	if got := echo(); got != want {
		t.Fatalf("terminal after handover: %q", got)
	}
	select {
	case <-exited:
		t.Fatal("old process left while a terminal was open")
	default:
	}
	conn.Close()
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Fatal("old process never exited")
	}
	if got, _ := get("/pid"); got != strconv.Itoa(pid) {
		t.Fatalf("port is gone with the old process, got %s", got)
	}
}
