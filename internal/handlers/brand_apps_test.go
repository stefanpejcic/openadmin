package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openadmin/internal/config"
)

const composeWithBrand = "services:\n  gavran:\n    container_name: gavran\n    volumes:\n      - /home:/home:ro\n      - /etc/openpanel/openpanel/brand-apps:/brand:ro\n"

// the other tests must not write to the real folder
func init() {
	setupBrandApps = func() {}
	BrandAppsDir = filepath.Join(os.TempDir(), "openadmin-test-brand-apps")
}

// withBrandApps has Gavran running with the module on, client is the webmail that runs
func withBrandApps(t *testing.T, compose, client string) *[]string {
	t.Helper()
	calls := withGavran(t, "mysql,gavran", compose)
	oldApps, oldDir, oldClient := BrandAppsDir, BrandDir, brandWebmailClient
	t.Cleanup(func() { BrandAppsDir, BrandDir, brandWebmailClient = oldApps, oldDir, oldClient })
	BrandAppsDir, BrandDir = filepath.Join(t.TempDir(), "apps"), t.TempDir()
	brandWebmailClient = func() string { return client }
	return calls
}

func brandConfig(name, logo, dark string) config.Data {
	return config.Data{"DEFAULT": {"brand_name": name, "logo": logo, "logo_dark": dark}}
}

func readBrand(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBrandAppsUploadedLogo(t *testing.T) {
	calls := withBrandApps(t, composeWithBrand, "golub")
	os.WriteFile(filepath.Join(BrandDir, "logo.png"), testPNG, 0o644)
	os.WriteFile(filepath.Join(BrandDir, "logo_dark.svg"), []byte(testSVG), 0o644)
	cfg := brandConfig(`"Acme  Hosting"`, "/brand/logo.png?v=0123456789ab", "/brand/logo_dark.svg?v=0123456789ab")
	os.WriteFile(filepath.Join(BrandDir, "favicon.png"), testPNG, 0o644)
	cfg["DEFAULT"]["favicon"] = "/brand/favicon.png?v=0123456789ab"
	if w := syncBrandApps(cfg); len(w) != 0 {
		t.Fatalf("warnings %v", w)
	}
	if got := readBrand(t, filepath.Join(BrandAppsDir, "brand.env")); got != "NAME=Acme Hosting\nLOGO=/brand/logo.png\nLOGO_DARK=/brand/logo_dark.svg\nICON=/brand/favicon.png\n" {
		t.Errorf("brand.env %q", got)
	}
	env := readBrand(t, GavranEnvPath)
	for _, want := range []string{"GAVRAN_EMBED_SECRET=", "GAVRAN_BRAND_NAME=Acme Hosting\n", "GAVRAN_BRAND_LOGO=/brand/logo.png\n", "GAVRAN_BRAND_LOGO_DARK=/brand/logo_dark.svg\n", "GAVRAN_BRAND_ICON=/brand/favicon.png\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("no %q in %s", want, env)
		}
	}
	// the apps don't run as root
	if st, err := os.Stat(filepath.Join(BrandAppsDir, "logo.png")); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("logo %v %v", st, err)
	}
	if got := strings.Join(*calls, "|"); got != "podman rm -f --ignore gavran|podman-compose up -d --no-deps gavran|opencli email-webmail client golub" {
		t.Errorf("calls %s", got)
	}

	// the same again starts nothing
	n := len(*calls)
	syncBrandApps(cfg)
	if len(*calls) != n {
		t.Errorf("started again: %v", (*calls)[n:])
	}

	// another picture under the same name has to be seen
	os.WriteFile(filepath.Join(BrandDir, "logo.png"), append(testPNG, 1), 0o644)
	syncBrandApps(cfg)
	if len(*calls) != n+3 {
		t.Errorf("new picture: %v", (*calls)[n:])
	}

	// cleared, both have their own name back
	syncBrandApps(brandConfig("", "", ""))
	if env := readBrand(t, GavranEnvPath); strings.Contains(env, "BRAND") || !strings.Contains(env, "GAVRAN_SECRET_KEY=") {
		t.Errorf("not cleared: %s", env)
	}
	if _, err := os.Stat(filepath.Join(BrandAppsDir, "logo.png")); err == nil {
		t.Error("the old logo is still there")
	}
}

func TestBrandAppsLink(t *testing.T) {
	withBrandApps(t, composeWithBrand, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/logo":
			_, _ = w.Write([]byte(testSVG))
		case "/gif":
			_, _ = w.Write([]byte("GIF89a\x01\x00\x01\x00"))
		case "/big":
			_, _ = w.Write(append(testPNG, make([]byte, brandAppsMax)...))
		case "/page":
			_, _ = w.Write([]byte("<html><body>not a logo</body></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if w := syncBrandApps(brandConfig("", srv.URL+"/logo", "")); len(w) != 0 {
		t.Fatalf("warnings %v", w)
	}
	if readBrand(t, filepath.Join(BrandAppsDir, "logo.svg")) != testSVG {
		t.Error("the logo behind the link was not saved")
	}
	for path, want := range map[string]string{"/gif": "only PNG", "/big": "512 KB", "/page": "only PNG", "/gone": "404"} {
		w := syncBrandApps(brandConfig("Acme", srv.URL+path, ""))
		if len(w) != 1 || !strings.Contains(w[0], want) {
			t.Errorf("%s: %v", path, w)
		}
		// a bad logo must not stop Gavran from starting
		if env := readBrand(t, GavranEnvPath); strings.Contains(env, "GAVRAN_BRAND_LOGO") || !strings.Contains(env, "GAVRAN_BRAND_NAME=Acme\n") {
			t.Errorf("%s: %s", path, env)
		}
	}
	if w := syncBrandApps(brandConfig("", "/static/logo.png", "")); len(w) != 1 {
		t.Errorf("a path: %v", w)
	}
}

func TestBrandAppsIconFromLink(t *testing.T) {
	withBrandApps(t, composeWithBrand, "")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("\x00\x00\x01\x00\x01\x00"))
	}))
	defer srv.Close()
	// an icon alone is fine, only the dark logo needs the other one
	cfg := brandConfig("", "", "")
	cfg["DEFAULT"]["favicon"] = srv.URL + "/favicon.ico"
	if w := syncBrandApps(cfg); len(w) != 0 {
		t.Fatalf("warnings %v", w)
	}
	if env := readBrand(t, GavranEnvPath); !strings.Contains(env, "GAVRAN_BRAND_ICON=/brand/favicon.ico\n") {
		t.Errorf("%s", env)
	}
	if w := syncBrandApps(brandConfig("", srv.URL+"/logo.ico", "")); len(w) != 1 {
		t.Errorf("an .ico is no logo: %v", w)
	}
}

func TestBrandAppsDarkLogoAlone(t *testing.T) {
	withBrandApps(t, composeWithBrand, "")
	os.WriteFile(filepath.Join(BrandDir, "logo_dark.png"), testPNG, 0o644)
	syncBrandApps(brandConfig("Acme", "", "/brand/logo_dark.png"))
	if env := readBrand(t, GavranEnvPath); strings.Contains(env, "LOGO") {
		t.Errorf("Gavran doesn't start with a dark logo alone: %s", env)
	}
}

func TestBrandAppsWithoutMount(t *testing.T) {
	withBrandApps(t, composeWithGavran, "")
	os.WriteFile(filepath.Join(BrandDir, "logo.png"), testPNG, 0o644)
	syncBrandApps(brandConfig("Acme", "/brand/logo.png", ""))
	if env := readBrand(t, GavranEnvPath); strings.Contains(env, "LOGO") || !strings.Contains(env, "GAVRAN_BRAND_NAME=Acme\n") {
		t.Errorf("a logo without the mount stops Gavran: %s", env)
	}
}

func TestBrandAppsNothingSet(t *testing.T) {
	calls := withBrandApps(t, composeWithBrand, "golub")
	syncBrandApps(brandConfig("", "", ""))
	if len(*calls) != 0 {
		t.Errorf("calls %v", *calls)
	}
	if _, err := os.Stat(filepath.Join(BrandAppsDir, "brand.env")); err == nil {
		t.Error("brand.env written without a name or logo")
	}
}

func TestBrandAppsKeepsHandWritten(t *testing.T) {
	withBrandApps(t, composeWithBrand, "")
	os.MkdirAll(filepath.Dir(GavranEnvPath), 0o700)
	os.WriteFile(GavranEnvPath, []byte("GAVRAN_EMBED_SECRET=x\nGAVRAN_BRAND_NAME=Mine\nGAVRAN_BRAND_ACCENT=#112233\n"), 0o600)
	if err := applyGavran(true); err != nil {
		t.Fatal(err)
	}
	if env := readBrand(t, GavranEnvPath); !strings.Contains(env, "NAME=Mine") {
		t.Errorf("%s", env)
	}
	syncBrandApps(brandConfig("Acme", "", ""))
	if env := readBrand(t, GavranEnvPath); strings.Contains(env, "Mine") || !strings.Contains(env, "ACCENT=#112233") {
		t.Errorf("%s", env)
	}
}

func TestBrandAppsName(t *testing.T) {
	for in, want := range map[string]string{"Acme\nGAVRAN_SECRET_KEY=x": "Acme GAVRAN_SECRET_KEY=x", strings.Repeat("š", 60): strings.Repeat("š", 32), "  a  b ": "a b"} {
		if got := brandAppsName(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestServiceMounts(t *testing.T) {
	four := "services:\n    golub:\n        image: x\n    gavran:\n        volumes:\n            - /a:/brand:ro\n"
	if !serviceMounts([]byte(four), "gavran", "/brand") || serviceMounts([]byte(four), "golub", "/brand") {
		t.Error("wrong service")
	}
}
