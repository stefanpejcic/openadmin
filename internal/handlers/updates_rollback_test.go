package handlers

import (
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestRollbackPanel(t *testing.T) {
	const oldEnv = "VERSION=\"2.1.2\"\nOTHER=1\n"
	const oldConfig = "[PANEL]\nautoupdate=on\nautopatch=on\n"
	cases := []struct {
		name                string
		pullFails, upFails  bool
		wantEnv, wantConfig string
		wantUps             int
		wantErr             bool
	}{
		{"success", false, false, "VERSION=\"2.0.40\"\nOTHER=1\n", "[PANEL]\nautoupdate=off\nautopatch=off\n", 1, false},
		{"pull fails", true, false, oldEnv, oldConfig, 0, true},
		{"compose fails", false, true, oldEnv, oldConfig, 2, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withScratchUpdatesPaths(t)
			os.WriteFile(UpdatesEnvPath, []byte(oldEnv), 0644)
			os.WriteFile(UpdatesConfigFilePath, []byte(oldConfig), 0644)

			ups := 0
			origPull, origUp := updatesPullImageRun, updatesComposeUpRun
			t.Cleanup(func() { updatesPullImageRun, updatesComposeUpRun = origPull, origUp })
			updatesPullImageRun = func(string) error {
				if env, _ := os.ReadFile(UpdatesEnvPath); string(env) != oldEnv {
					t.Errorf(".env changed before the pull: %q", env)
				}
				if c.pullFails {
					return &ftpStubError{"no such image"}
				}
				return nil
			}
			updatesComposeUpRun = func() error {
				ups++
				if c.upFails && ups == 1 {
					return &ftpStubError{"compose failed"}
				}
				return nil
			}

			if msg := rollbackPanel("2.0.40"); (msg != "") != c.wantErr {
				t.Fatalf("message = %q, want error %v", msg, c.wantErr)
			}
			if env, _ := os.ReadFile(UpdatesEnvPath); string(env) != c.wantEnv {
				t.Errorf(".env = %q, want %q", env, c.wantEnv)
			}
			if cfg, _ := os.ReadFile(UpdatesConfigFilePath); string(cfg) != c.wantConfig {
				t.Errorf("config = %q, want %q", cfg, c.wantConfig)
			}
			if ups != c.wantUps {
				t.Errorf("compose up ran %d times, want %d", ups, c.wantUps)
			}
		})
	}
}

func TestRollbackPostTurnsOffAutomaticUpdates(t *testing.T) {
	withScratchUpdatesPaths(t)
	os.WriteFile(UpdatesConfigFilePath, []byte("[PANEL]\nautoupdate=on\nautopatch=on\n"), 0644)
	origPull, origUp := updatesPullImageRun, updatesComposeUpRun
	updatesPullImageRun = func(string) error { return nil }
	updatesComposeUpRun = func() error { return nil }
	t.Cleanup(func() { updatesPullImageRun, updatesComposeUpRun = origPull, origUp })

	srv, client := newUpdatesTestServer(t, &Updates{})
	resp, err := client.PostForm(srv.URL+"/api/docker-tags", url.Values{"version": {"2.0.40"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cfg, _ := os.ReadFile(UpdatesConfigFilePath); strings.Contains(string(cfg), "=on") {
		t.Fatalf("automatic updates still on: %q", cfg)
	}
}
