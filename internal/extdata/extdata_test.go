package extdata

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"openadmin/internal/cluster"
	"openadmin/internal/config"
)

func setup(t *testing.T, settings string, master func(string, time.Duration) ([]byte, error)) {
	t.Helper()
	oldPath, oldMaster, oldCache := config.OpenpanelConfigPath, fromMaster, EOLCacheDir
	t.Cleanup(func() { config.OpenpanelConfigPath, fromMaster, EOLCacheDir = oldPath, oldMaster, oldCache })
	d := t.TempDir()
	config.OpenpanelConfigPath, fromMaster, EOLCacheDir = filepath.Join(d, "openpanel.config"), master, filepath.Join(d, "cache")
	if err := os.WriteFile(config.OpenpanelConfigPath, []byte("[PANEL]\n"+settings), 0o600); err != nil {
		t.Fatal(err)
	}
}

func notSlave(string, time.Duration) ([]byte, error) { return nil, cluster.ErrNotSlave }

func TestOSEOL(t *testing.T) {
	asked, up := 0, true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		if !up || r.URL.Path != "/debian/13.json" {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"eol":"2028-08-09","extendedSupport":false}`))
	}))
	defer srv.Close()
	const debian = "Debian GNU/Linux 13 (trixie)"

	setup(t, "eol_url="+srv.URL+"\n", notSlave)
	for range 2 {
		if e := OSEOL(context.Background(), debian); e.EOL != "2028-08-09" || e.ExtendedSupport != "" {
			t.Fatalf("%+v", e)
		}
	}
	if asked != 1 {
		t.Fatalf("asked %d times, the second answer should come from the disk", asked)
	}
	// an old answer survives a service that is down
	path := filepath.Join(EOLCacheDir, "eol-debian-13.json")
	if err := os.WriteFile(path, []byte(`{"eol":"2028-01-01","fetched_at":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	up = false
	if e := OSEOL(context.Background(), debian); e.EOL != "2028-01-01" || asked != 2 {
		t.Fatalf("%+v after %d requests", e, asked)
	}
	if e := OSEOL(context.Background(), "Plan 9"); e.EOL != "" || asked != 2 {
		t.Fatal("asked about an unknown system")
	}
}

func TestOffAsksNobody(t *testing.T) {
	setup(t, "eol_url=off\nimage_versions=no\n", func(url string, _ time.Duration) ([]byte, error) {
		t.Errorf("asked for %s", url)
		return nil, errors.New("unexpected")
	})
	if e := OSEOL(context.Background(), "Debian GNU/Linux 13 (trixie)"); e.EOL != "" {
		t.Fatalf("%+v", e)
	}
	if !Off("image_versions") || Off("screenshots") {
		t.Fatal("wrong switches")
	}
}

func TestSlaveAsksTheMaster(t *testing.T) {
	direct := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { direct++ }))
	defer srv.Close()
	setup(t, "", func(string, time.Duration) ([]byte, error) { return []byte("master"), nil })
	if b, err := Get(context.Background(), srv.URL, time.Second); err != nil || string(b) != "master" || direct != 0 {
		t.Fatalf("%q %v %d", b, err, direct)
	}
	fromMaster = func(string, time.Duration) ([]byte, error) { return nil, cluster.ErrFileNotFound }
	if _, err := Get(context.Background(), srv.URL, time.Second); !errors.Is(err, ErrNotFound) || direct != 0 {
		t.Fatalf("%v %d", err, direct)
	}
	fromMaster = func(string, time.Duration) ([]byte, error) { return nil, errors.New("could not reach the master") }
	if _, err := Get(context.Background(), srv.URL, time.Second); err != nil || direct != 1 {
		t.Fatalf("%v %d", err, direct)
	}
}
