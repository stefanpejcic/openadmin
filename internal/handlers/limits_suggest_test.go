package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const suggestCompose = `services:
  caddy:
    container_name: caddy
    environment:
      # admin API on a socket
      - CADDY_ADMIN=unix//run/caddy-admin.sock
    mem_limit: ${CADDY_RAM}
  phpmyadmin:
    container_name: phpmyadmin
  gavran:
    container_name: gavran
`

// withSuggestions points everything at a temp dir, phpMyAdmin on and Gavran off, and returns a setter for a container's memory in MB
func withSuggestions(t *testing.T) func(container string, usedMB int64, limit string) {
	t.Helper()
	withScratchGlobalEnvPath(t)
	dir := t.TempDir()
	sug, root, ram, compose, modules, out := LimitsSuggestionsDir, limitsCgroupRoot, limitsServerRAM, ModulesDockerComposePath, ModulesConfigFilePath, limitsPodmanOut
	t.Cleanup(func() {
		LimitsSuggestionsDir, limitsCgroupRoot, limitsServerRAM, ModulesDockerComposePath, ModulesConfigFilePath, limitsPodmanOut = sug, root, ram, compose, modules, out
	})
	LimitsSuggestionsDir = filepath.Join(dir, "suggestions")
	limitsCgroupRoot = dir
	limitsServerRAM = func() int64 { return 4 << 30 }
	ModulesDockerComposePath = LimitsComposePath
	ModulesConfigFilePath = filepath.Join(dir, "openpanel.config")
	limitsPodmanOut = func(args ...string) (string, error) { return "/" + args[len(args)-1] + "\n", nil }
	os.WriteFile(LimitsComposePath, []byte(suggestCompose), 0o644)
	os.WriteFile(GlobalEnvPath, []byte("CADDY_RAM=\"1g\"\nCADDY_CPUS=\"1.0\"\n\nPHPMYADMIN_RAM=\"1.0G\"\n"), 0o644)
	os.WriteFile(ModulesConfigFilePath, []byte("[DEFAULT]\nenabled_modules=\"mysql,phpmyadmin\"\n"), 0o644)
	return func(container string, usedMB int64, limit string) {
		c := filepath.Join(dir, container)
		os.MkdirAll(c, 0o755)
		// 500 MB of file cache on top, it can't count as used
		os.WriteFile(filepath.Join(c, "memory.current"), []byte(fmtLimit(float64((usedMB+500)<<20))+"\n"), 0o644)
		os.WriteFile(filepath.Join(c, "memory.stat"), []byte("anon 1\nfile 524288000\ninactive_file 419430400\nactive_file 104857600\n"), 0o644)
		os.WriteFile(filepath.Join(c, "memory.max"), []byte(limit+"\n"), 0o644)
	}
}

func readDay(t *testing.T, day, readings int) time.Time {
	t.Helper()
	at := time.Date(2026, 3, day, 1, 0, 0, 0, time.UTC)
	for range readings {
		if err := readSuggestionMemory(at); err != nil {
			t.Fatal(err)
		}
		at = at.Add(memoryReadEvery)
	}
	return at
}

func suggestionNames(now time.Time) string {
	var names []string
	for _, s := range limitsSuggestions([]string{"mysql", "phpmyadmin"}, now) {
		names = append(names, s.Name)
	}
	return strings.Join(names, ",")
}

func TestGavranSuggestionNeedsLastingUse(t *testing.T) {
	mem := withSuggestions(t)
	mem("phpmyadmin", 1000, "1073741824")
	if got := suggestionNames(readDay(t, 1, 80)); got != "" {
		t.Fatalf("one day with a long import: %q", got)
	}
	readDay(t, 2, memoryHighReadings-1)
	mem("phpmyadmin", 810, "1073741824")
	if got := suggestionNames(readDay(t, 3, 50)); got != "" {
		t.Fatalf("short peaks and use under 80%%: %q", got)
	}
	mem("phpmyadmin", 830, "1073741824")
	readDay(t, 4, memoryHighReadings)
	now := readDay(t, 5, memoryHighReadings)
	s := limitsSuggestions([]string{"phpmyadmin"}, now)
	if len(s) != 1 || !strings.Contains(s[0].Text, "over 80% of its 1 GB for an hour or more on 3 of the last 7 days") {
		t.Fatalf("3 busy days: %+v", s)
	}
	if got := suggestionNames(now.AddDate(0, 0, 3)); got != "" {
		t.Fatalf("days older than a week still count: %q", got)
	}
	mem("phpmyadmin", 830, "2147483648")
	if got := suggestionNames(readDay(t, 5, 1)); got != "" {
		t.Fatalf("shown for a limit that was already raised: %q", got)
	}
}

func TestGavranSuggestionPossible(t *testing.T) {
	withSuggestions(t)
	for mods, want := range map[string]bool{"phpmyadmin": true, "phpmyadmin,gavran": false, "gavran": false, "": false} {
		if got := gavranPossible(strings.Split(mods, ",")); got != want {
			t.Errorf("%q: %v", mods, got)
		}
	}
	os.WriteFile(ModulesDockerComposePath, []byte("services:\n  phpmyadmin:\n"), 0o644)
	if gavranPossible([]string{"phpmyadmin"}) {
		t.Error("suggested without gavran in the compose file")
	}
}

func TestCaddySuggestionThreshold(t *testing.T) {
	for _, c := range []struct {
		name   string
		usedMB int64
		ramGB  int64
		want   string
	}{
		{"small", 250, 4, ""},
		{"busy on a small server", 320, 4, "caddy"},
		{"same use on a big server", 320, 64, ""},
		{"a lot on a big server", 3400, 64, "caddy"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mem := withSuggestions(t)
			limitsServerRAM = func() int64 { return c.ramGB << 30 }
			mem("caddy", c.usedMB, "max")
			readDay(t, 1, memoryHighReadings)
			if got := suggestionNames(readDay(t, 2, memoryHighReadings)); got != "" {
				t.Fatalf("shown after 2 days: %q", got)
			}
			if got := suggestionNames(readDay(t, 3, memoryHighReadings)); got != c.want {
				t.Fatalf("got %q", got)
			}
		})
	}
}

func TestNoReadingWithoutLimitOrContainer(t *testing.T) {
	mem := withSuggestions(t)
	mem("phpmyadmin", 1000, "max")
	readDay(t, 1, 1)
	limitsPodmanOut = func(...string) (string, error) { return "", os.ErrNotExist }
	readDay(t, 1, 1)
	if _, err := os.Stat(LimitsSuggestionsDir); !os.IsNotExist(err) {
		t.Error("a reading was saved")
	}
}

func TestComposeWithCaddyGOGC(t *testing.T) {
	out, ok := composeWithCaddyGOGC(suggestCompose)
	want := strings.Replace(suggestCompose, "caddy-admin.sock\n", "caddy-admin.sock\n      - GOGC=${CADDY_GOGC:-100}\n", 1)
	if !ok || out != want {
		t.Fatalf("%v\n%s", ok, out)
	}
	if again, ok := composeWithCaddyGOGC(out); !ok || again != out {
		t.Error("added twice")
	}
	if tg := composeKeyTargets(out)["CADDY_GOGC"]; tg.container != "caddy" {
		t.Errorf("a change on the page wouldn't offer to restart caddy: %+v", tg)
	}
	for name, compose := range map[string]string{
		"own value":      strings.Replace(suggestCompose, "caddy-admin.sock\n", "caddy-admin.sock\n      - GOGC=75\n", 1),
		"no environment": "services:\n  caddy:\n    container_name: caddy\n  other:\n    environment:\n      - CADDY_ADMIN=x\n",
	} {
		if out, ok := composeWithCaddyGOGC(compose); ok || out != compose {
			t.Errorf("%s: changed", name)
		}
	}
}

func TestEnvWith(t *testing.T) {
	env := "CADDY_RAM=\"1g\"\nCADDY_CPUS=\"1.0\"\n\n# php\nPMA_X=1\n"
	added := envWith(env, "CADDY_GOGC", "50")
	if added != "CADDY_RAM=\"1g\"\nCADDY_CPUS=\"1.0\"\nCADDY_GOGC=\"50\"\n\n# php\nPMA_X=1\n" {
		t.Errorf("added: %q", added)
	}
	if got := envWith(added, "CADDY_GOGC", "100"); got != strings.Replace(added, `"50"`, `"100"`, 1) {
		t.Errorf("replaced: %q", got)
	}
	if got := envWith("A=1", "CADDY_GOGC", "50"); got != "A=1\nCADDY_GOGC=\"50\"\n" {
		t.Errorf("no group: %q", got)
	}
}

func TestApplyCaddyGOGC(t *testing.T) {
	withSuggestions(t)
	orig := limitsRecreateRun
	t.Cleanup(func() { limitsRecreateRun = orig })
	envBefore, _ := os.ReadFile(GlobalEnvPath)

	// podman refuses the new container, the old one has to come back from the old files
	calls := 0
	limitsRecreateRun = func(tg limitTarget) (string, []string, error) {
		calls++
		env, _ := os.ReadFile(GlobalEnvPath)
		if set := strings.Contains(string(env), "CADDY_GOGC"); set != (calls == 1) {
			t.Errorf("call %d with GOGC %v", calls, set)
		}
		if calls == 1 {
			return "", nil, errors.New("no such image")
		}
		return "", nil, nil
	}
	if err := applyCaddyGOGC(); err == nil || calls != 2 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
	env, _ := os.ReadFile(GlobalEnvPath)
	compose, _ := os.ReadFile(LimitsComposePath)
	if string(env) != string(envBefore) || string(compose) != suggestCompose {
		t.Fatal("files not put back")
	}
	if !caddyGOGCPossible() {
		t.Fatal("a failed try closed the suggestion")
	}

	limitsRecreateRun = func(limitTarget) (string, []string, error) { return "", nil, nil }
	if err := applyCaddyGOGC(); err != nil {
		t.Fatal(err)
	}
	env, _ = os.ReadFile(GlobalEnvPath)
	if v, _ := dotenvValue(string(env), "CADDY_GOGC"); v != "50" || caddyGOGCPossible() {
		t.Fatalf("CADDY_GOGC=%q", v)
	}
	os.WriteFile(GlobalEnvPath, []byte(envWith(string(env), "CADDY_GOGC", "100")), 0o644)
	if caddyGOGCPossible() {
		t.Error("suggested again after the admin turned it off")
	}
}

func TestSuggestionsOnPageAndDismiss(t *testing.T) {
	withSuggestions(t)
	l := &Limits{}
	srv, client := newLimitsTestServer(t, l)
	page := func() string {
		resp, err := client.Get(srv.URL + "/services/limits")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	if strings.Contains(page(), "data-suggestion=") {
		t.Fatal("shown without readings")
	}
	days := map[string]int{}
	for i := range memoryHighDays {
		days[time.Now().AddDate(0, 0, -i).Format(time.DateOnly)] = memoryHighReadings
	}
	os.MkdirAll(LimitsSuggestionsDir, 0o755)
	for name, high := range map[string]int64{"caddy": caddyHighMin, "gavran": (1 << 30) * pmaHighPct / 100} {
		raw, _ := json.Marshal(memoryLog{high, days})
		os.WriteFile(suggestionFile(name+".json"), raw, 0o644)
	}
	body := page()
	for _, want := range []string{`data-suggestion="caddy"`, "It held over 300 MB", "all websites are down for a few seconds", `action="/services/limits/caddy-gogc"`, `data-suggestion="gavran"`, "80% of its 1 GB", `href="/settings/modules?q=gavran"`} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q", want)
		}
	}
	dismiss := func(name string) int {
		req := httptest.NewRequest(http.MethodPost, "/services/limits/dismiss", strings.NewReader(url.Values{"name": {name}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		l.ServeSuggestionDismiss(rec, req)
		return rec.Code
	}
	if code := dismiss("../x"); code != http.StatusBadRequest {
		t.Errorf("unknown name: %d", code)
	}
	if code := dismiss("gavran"); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if body := page(); strings.Contains(body, `data-suggestion="gavran"`) || !strings.Contains(body, `data-suggestion="caddy"`) {
		t.Error("closing one has to leave the other")
	}
}
