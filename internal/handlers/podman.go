// This file implements the /server/podman page: podman info, table listings
// for images/volumes/networks, and (for images) management -- per-image
// delete/pull, plus page-wide "pull every missing stack image" / "delete
// every unused image" bulk actions. The images table also cross-references
// the new-user compose stack (podmanStackImages) so an image that stack
// declares but hasn't been pulled into the shared store yet still shows up,
// flagged as not-downloaded with a one-click Pull. All of these run
// asynchronously with the browser polling ServePodmanImageActionStatus /
// ServePodmanImagesBulkStatus, mirroring the services table's
// pendingServiceActions pattern in services.go. Volumes/networks management
// and compose actions beyond this are still out of scope -- display only.
package handlers

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/csrf"
	"gopkg.in/yaml.v3"

	"openadmin/internal/auth"
	"openadmin/internal/podman"
	"openadmin/internal/webtemplates"
)

// Podman bundles the /server/podman handler.
type Podman struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
}

// runs podman against context, default for root's stack or a user's rootless one, returns stdout and stderr together, swapped in tests
var podmanRunContextRun = func(context string, args ...string) (string, error) {
	cmd, err := podman.Command(context, args...)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	return out.String(), err
}

// podmanRunRun is root's default context, what the Info/Images/Volumes/Networks tabs list
var podmanRunRun = func(args ...string) (string, error) {
	return podmanRunContextRun("default", args...)
}

// stdout only for anything parsed as JSON, podman puts warnings like "is not a manifest list" on stderr even on success and they'd break the JSON
var podmanRunRunStdout = func(args ...string) (string, error) {
	cmd, err := podman.Command("default", args...)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	err = cmd.Run()
	return out.String(), err
}

// podmanInfoText is podman info as is, on failure the output usually has the error so show it
func podmanInfoText() string {
	out, err := podmanRunRun("info")
	if err != nil && strings.TrimSpace(out) == "" {
		return "Failed to get podman info: " + err.Error()
	}
	return out
}

type podmanInfoField struct {
	Label string
	Value string
}

// podmanInfoSection is one card on the Info tab
type podmanInfoSection struct {
	Title  string
	Fields []podmanInfoField
}

// podmanInfoOverview is the Info tab, a few headline numbers and the rest grouped by host, runtime and storage
type podmanInfoOverview struct {
	Version                   string
	Runtime                   string
	Running, Paused, Stopped  int
	Images                    int
	StorageUsed, StorageTotal string
	StoragePct                int
	Network                   string
	Sections                  []podmanInfoSection
}

// podmanInfoOverview reads the `podman info` yaml, nil if it doesn't parse
func podmanInfoOverviewFrom(raw string) *podmanInfoOverview {
	var doc struct {
		Host struct {
			Arch          string `yaml:"arch"`
			CPUs          int    `yaml:"cpus"`
			Uptime        string `yaml:"uptime"`
			Hostname      string `yaml:"hostname"`
			Kernel        string `yaml:"kernel"`
			CgroupManager string `yaml:"cgroupManager"`
			CgroupVersion string `yaml:"cgroupVersion"`
			Network       string `yaml:"networkBackend"`
			LogDriver     string `yaml:"logDriver"`
			Distribution  struct {
				Distribution string `yaml:"distribution"`
				Version      string `yaml:"version"`
			} `yaml:"distribution"`
			OCIRuntime struct {
				Name    string `yaml:"name"`
				Version string `yaml:"version"`
			} `yaml:"ociRuntime"`
			Conmon struct {
				Version string `yaml:"version"`
			} `yaml:"conmon"`
			Security struct {
				Rootless bool `yaml:"rootless"`
				Seccomp  bool `yaml:"seccompEnabled"`
				AppArmor bool `yaml:"apparmorEnabled"`
				SELinux  bool `yaml:"selinuxEnabled"`
			} `yaml:"security"`
		} `yaml:"host"`
		Store struct {
			GraphDriverName    string            `yaml:"graphDriverName"`
			GraphRoot          string            `yaml:"graphRoot"`
			GraphRootUsed      float64           `yaml:"graphRootUsed"`
			GraphRootAllocated float64           `yaml:"graphRootAllocated"`
			GraphStatus        map[string]string `yaml:"graphStatus"`
			ContainerStore     struct {
				Number  int `yaml:"number"`
				Running int `yaml:"running"`
				Paused  int `yaml:"paused"`
				Stopped int `yaml:"stopped"`
			} `yaml:"containerStore"`
			ImageStore struct {
				Number int `yaml:"number"`
			} `yaml:"imageStore"`
		} `yaml:"store"`
		Version struct {
			Version    string `yaml:"Version"`
			APIVersion string `yaml:"APIVersion"`
			GoVersion  string `yaml:"GoVersion"`
			BuiltTime  string `yaml:"BuiltTime"`
		} `yaml:"version"`
		Registries struct {
			Search []string `yaml:"search"`
		} `yaml:"registries"`
	}
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || doc.Version.Version == "" {
		return nil
	}
	h, st := doc.Host, doc.Store
	dash := func(s string) string {
		if strings.TrimSpace(s) == "" {
			return "—"
		}
		return s
	}
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	pct := func(used, total float64) int {
		if total <= 0 {
			return 0
		}
		return int(used/total*100 + 0.5)
	}
	// crun prints several lines and conmon a commit, the first part is enough
	firstPart := func(s string) string {
		s = strings.SplitN(strings.TrimSpace(s), "\n", 2)[0]
		return strings.TrimSpace(strings.SplitN(s, ",", 2)[0])
	}
	uptime := h.Uptime
	if i := strings.Index(uptime, "(Approximately "); i != -1 {
		uptime = strings.TrimSuffix(uptime[i+len("(Approximately "):], ")")
	}
	runtime := strings.TrimSpace(strings.TrimPrefix(firstPart(h.OCIRuntime.Version), h.OCIRuntime.Name+" version"))
	if runtime != "" {
		runtime = h.OCIRuntime.Name + " " + runtime
	} else {
		runtime = h.OCIRuntime.Name
	}
	osName := strings.TrimSpace(doc.Host.Distribution.Distribution + " " + doc.Host.Distribution.Version)
	security := "seccomp " + onOff(h.Security.Seccomp) + ", AppArmor " + onOff(h.Security.AppArmor) + ", SELinux " + onOff(h.Security.SELinux)
	driver := st.GraphDriverName
	if fs := st.GraphStatus["Backing Filesystem"]; fs != "" && driver != "" {
		driver += " on " + fs
	}
	mode := "rootful"
	if h.Security.Rootless {
		mode = "rootless"
	}
	return &podmanInfoOverview{
		Version: doc.Version.Version, Runtime: dash(runtime),
		Running: st.ContainerStore.Running, Paused: st.ContainerStore.Paused, Stopped: st.ContainerStore.Stopped,
		Images:      st.ImageStore.Number,
		StorageUsed: podmanFormatSize(st.GraphRootUsed), StorageTotal: podmanFormatSize(st.GraphRootAllocated),
		StoragePct: pct(st.GraphRootUsed, st.GraphRootAllocated),
		Network:    dash(h.Network),
		Sections: []podmanInfoSection{
			{"Host", []podmanInfoField{
				{"Hostname", dash(h.Hostname)},
				{"OS", dash(osName)},
				{"Kernel", dash(h.Kernel)},
				{"Architecture", dash(h.Arch)},
				{"CPUs", strconv.Itoa(h.CPUs)},
				{"Uptime", dash(uptime)},
			}},
			{"Runtime", []podmanInfoField{
				{"Podman", doc.Version.Version + " (API " + dash(doc.Version.APIVersion) + ", " + dash(doc.Version.GoVersion) + ")"},
				{"OCI runtime", dash(runtime)},
				{"Conmon", dash(strings.TrimPrefix(firstPart(h.Conmon.Version), "conmon version "))},
				{"Network", dash(h.Network)},
				{"Cgroups", dash(strings.TrimSpace(h.CgroupVersion + " " + h.CgroupManager))},
				{"Mode", mode},
				{"Security", security},
				{"Log driver", dash(h.LogDriver)},
				{"Registries", dash(strings.Join(doc.Registries.Search, ", "))},
			}},
			{"Storage", []podmanInfoField{
				{"Driver", dash(driver)},
				{"Root", dash(st.GraphRoot)},
				{"Rootful containers", strconv.Itoa(st.ContainerStore.Number)},
				{"Images", strconv.Itoa(st.ImageStore.Number)},
			}},
		},
	}
}

type podmanImageRow struct {
	ID               string // short, display-only
	FullID           string // used for the delete action
	Repository       string
	Tag              string
	Size             string
	SizeBytes        float64 // raw value backing Size, for numeric sort
	Created          string
	SystemContainers int  // containers in root's own local podman
	UserContainers   int  // containers across every hosting user's rootless podman
	NotDownloaded    bool // referenced by the new-user stack, but not yet pulled

	// filled from podmanUpdateStatusCache, never checked on its own, UpdateChecked stays false until a row or bulk check ran
	UpdateChecked   bool
	UpdateAvailable bool

	// from podmanVulnStatusCache, on demand like updates but only the bulk check since Trivy is slow
	VulnChecked bool
	VulnCount   int
	// unique CVEs split by whether a fixed package exists, the raw count above lists one CVE once per package
	VulnFixable         int
	VulnNoFix           int
	VulnCriticalFixable int
}

type podmanVolumeRow struct {
	Name       string
	Driver     string
	Mountpoint string
	Created    string
}

type podmanNetworkRow struct {
	ID      string
	Name    string
	Driver  string
	Subnet  string
	Created string
}

// podmanShortID is the 12 char id podman's CLI shows
func podmanShortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// podmanStringField tries a few casings like Id and ID since podman changed them
func podmanStringField(obj map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := obj[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// podmanFormatCreated gives yyyy-mm-dd hh:mm:ss from either a unix number or RFC3339, depends on the podman version
func podmanFormatCreated(v interface{}) string {
	switch val := v.(type) {
	case float64:
		return time.Unix(int64(val), 0).Format("2006-01-02 15:04:05")
	case string:
		if t, err := time.Parse(time.RFC3339, val); err == nil {
			return t.Format("2006-01-02 15:04:05")
		}
		return val
	default:
		return ""
	}
}

// podmanFormatSize gives a readable size like 128.4 MB on podman's scale
func podmanFormatSize(v interface{}) string {
	f, ok := v.(float64)
	if !ok {
		return ""
	}
	const unit = 1000.0
	if f < unit {
		return strconv.FormatFloat(f, 'f', 0, 64) + " B"
	}
	div, exp := unit, 0
	for n := f / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	units := []string{"kB", "MB", "GB", "TB", "PB"}
	if exp >= len(units) {
		exp = len(units) - 1
	}
	s := strconv.FormatFloat(f/div, 'f', 2, 64)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return s + " " + units[exp]
}

// podmanSplitRef splits on the last : after the last / so a registry host:port isn't taken as the tag, missing parts are <none> like the CLI shows
func podmanSplitRef(name string) (repo, tag string) {
	if name == "" {
		return "<none>", "<none>"
	}
	slash := strings.LastIndex(name, "/")
	if idx := strings.LastIndex(name[slash+1:], ":"); idx != -1 {
		idx += slash + 1
		return name[:idx], name[idx+1:]
	}
	return name, "<none>"
}

// podmanImageRepoTag uses RepoTags, falls back to Names since some podman versions leave RepoTags null when only digests are set
func podmanImageRepoTag(item map[string]interface{}) (repo, tag string) {
	name := ""
	if tags, ok := item["RepoTags"].([]interface{}); ok && len(tags) > 0 {
		if s, ok := tags[0].(string); ok && s != "" {
			name = s
		}
	}
	if name == "" {
		if names, ok := item["Names"].([]interface{}); ok && len(names) > 0 {
			if s, ok := names[0].(string); ok && s != "" {
				name = s
			}
		}
	}
	return podmanSplitRef(name)
}

// podmanNormalizeRef qualifies refs like podman does, nginx:alpine becomes docker.io/library/nginx:alpine, so compose refs match podman images and don't all look missing
func podmanNormalizeRef(ref string) string {
	if ref == "" {
		return ref
	}
	firstSlash := strings.Index(ref, "/")
	if firstSlash == -1 {
		return "docker.io/library/" + ref
	}
	maybeDomain := ref[:firstSlash]
	if maybeDomain == "localhost" || strings.ContainsAny(maybeDomain, ".:") {
		// Already has an explicit registry host (possibly with a port).
		return ref
	}
	return "docker.io/" + ref
}

// podmanNormalizeAndDedupRefs normalizes, dedupes and sorts
func podmanNormalizeAndDedupRefs(refs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		norm := podmanNormalizeRef(ref)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	sort.Strings(out)
	return out
}

// compose file for new users' stacks, all its images should be in the shared store already so the Images tab flags missing ones with a Pull, like after a version bump without prefetch
const podmanStackComposePath = "/etc/openpanel/docker/compose/2.0/docker-compose.yml"

var (
	composeImageLineRe  = regexp.MustCompile(`(?m)^\s*image:\s*(\S+)`)
	composeVarDefaultRe = regexp.MustCompile(`\$\{[A-Za-z0-9_]+:-([^}]*)\}`)
)

// podmanParseComposeImages pulls every image: from podman-compose config output
func podmanParseComposeImages(yamlBytes []byte) []string {
	var doc map[string]interface{}
	if err := yaml.Unmarshal(yamlBytes, &doc); err != nil {
		return nil
	}
	services, _ := doc["services"].(map[string]interface{})
	seen := map[string]bool{}
	var images []string
	for _, svc := range services {
		svcMap, ok := svc.(map[string]interface{})
		if !ok {
			continue
		}
		img, _ := svcMap["image"].(string)
		if img == "" || seen[img] {
			continue
		}
		seen[img] = true
		images = append(images, img)
	}
	sort.Strings(images)
	return images
}

// podmanParseComposeImagesRaw greps image: lines from the raw file resolving ${VAR:-default} like install.sh does, a var with no default is skipped
func podmanParseComposeImagesRaw(raw string) []string {
	seen := map[string]bool{}
	var images []string
	for _, m := range composeImageLineRe.FindAllStringSubmatch(raw, -1) {
		img := strings.Trim(m[1], `"'`)
		img = composeVarDefaultRe.ReplaceAllString(img, "$1")
		if img == "" || strings.Contains(img, "${") || seen[img] {
			continue
		}
		seen[img] = true
		images = append(images, img)
	}
	sort.Strings(images)
	return images
}

// podmanStackImages tries podman-compose config first and falls back to the raw parse when that fails or returns nothing, same as install.sh
func podmanStackImages() []string {
	dir := filepath.Dir(podmanStackComposePath)
	stdout, err := composeConfig("default", dir, podmanStackComposePath)
	if err == nil {
		if images := podmanParseComposeImages([]byte(stdout)); len(images) > 0 {
			return podmanNormalizeAndDedupRefs(images)
		}
	}

	raw, err := os.ReadFile(podmanStackComposePath)
	if err != nil {
		return nil
	}
	return podmanNormalizeAndDedupRefs(podmanParseComposeImagesRaw(string(raw)))
}

// containers per image id, System is root's podman and User is summed over all users, storage is shared so an id can be in both
type podmanImageUsage struct {
	System int
	User   int
}

// podmanUserContexts is every per-user rootless context from users.server, which holds a username or one of the local values for root
func podmanUserContexts(db *sql.DB) []string {
	if db == nil {
		return nil
	}
	rows, err := db.Query("SELECT DISTINCT server FROM users WHERE server IS NOT NULL AND server != ''")
	if err != nil {
		return nil
	}
	defer rows.Close()

	var contexts []string
	for rows.Next() {
		var ctx string
		if err := rows.Scan(&ctx); err != nil {
			continue
		}
		if ctx != "" && !podman.IsLocal(ctx) {
			contexts = append(contexts, ctx)
		}
	}
	return contexts
}

// ImageID of every container in context, running or not, an unreachable context is skipped so one dead user doesn't blank everyone's counts
func podmanContainerImageIDs(context string) []string {
	out, err := podmanRunContextRun(context, "ps", "-a", "--format", "json")
	if err != nil {
		return nil
	}
	var raw []map[string]interface{}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil
	}
	ids := make([]string, 0, len(raw))
	for _, item := range raw {
		if id := podmanStringField(item, "ImageID", "Image ID"); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// root's containers first, then users' rootless ones concurrently but bounded so hundreds of users don't spawn hundreds of podmans
func podmanImageUsageCounts(db *sql.DB) map[string]*podmanImageUsage {
	usage := map[string]*podmanImageUsage{}
	var mu sync.Mutex

	add := func(ids []string, system bool) {
		mu.Lock()
		defer mu.Unlock()
		for _, id := range ids {
			u, ok := usage[id]
			if !ok {
				u = &podmanImageUsage{}
				usage[id] = u
			}
			if system {
				u.System++
			} else {
				u.User++
			}
		}
	}

	add(podmanContainerImageIDs("default"), true)

	const maxConcurrency = 8
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	for _, ctx := range podmanUserContexts(db) {
		wg.Add(1)
		sem <- struct{}{}
		go func(ctx string) {
			defer wg.Done()
			defer func() { <-sem }()
			add(podmanContainerImageIDs(ctx), false)
		}(ctx)
	}
	wg.Wait()

	return usage
}

// podman images as rows with usage, plus a NotDownloaded row for each stack image missing from the shared store
func podmanListImages(usage map[string]*podmanImageUsage, stackImages []string) []podmanImageRow {
	out, err := podmanRunRun("images", "--format", "json")
	var raw []map[string]interface{}
	if err == nil {
		_ = json.Unmarshal([]byte(out), &raw)
	}

	updateStatus := podmanUpdateStatusSnapshot()
	vulnStatus := podmanVulnStatusSnapshot()

	rows := make([]podmanImageRow, 0, len(raw)+len(stackImages))
	present := map[string]bool{}
	seenIDs := map[string]bool{}
	for _, item := range raw {
		fullID := podmanStringField(item, "Id", "ID")
		// additionalimagestores makes podman images list the same id twice, the second one ReadOnly, skip it or every image shows twice
		if fullID != "" && seenIDs[fullID] {
			continue
		}
		if fullID != "" {
			seenIDs[fullID] = true
		}
		repo, tag := podmanImageRepoTag(item)
		if repo != "<none>" && tag != "<none>" {
			present[repo+":"+tag] = true
		}
		var system, user int
		if u := usage[fullID]; u != nil {
			system, user = u.System, u.User
		}
		var updateChecked, updateAvailable bool
		if st, ok := updateStatus[repo+":"+tag]; ok {
			updateChecked, updateAvailable = true, st.Available
		}
		var vulnChecked bool
		var vulnCount int
		var vulnSum podmanVulnSummary
		if st, ok := vulnStatus[repo+":"+tag]; ok {
			vulnChecked, vulnCount = true, st.Count
			_, vulnSum = podmanGroupVulns(st.Details)
		}
		sizeBytes, _ := item["Size"].(float64)
		rows = append(rows, podmanImageRow{
			ID:                  podmanShortID(fullID),
			FullID:              fullID,
			Repository:          repo,
			Tag:                 tag,
			Size:                podmanFormatSize(item["Size"]),
			SizeBytes:           sizeBytes,
			Created:             podmanFormatCreated(item["Created"]),
			SystemContainers:    system,
			UserContainers:      user,
			UpdateChecked:       updateChecked,
			VulnChecked:         vulnChecked,
			VulnCount:           vulnCount,
			VulnFixable:         vulnSum.Fixable,
			VulnNoFix:           vulnSum.NoFix,
			VulnCriticalFixable: vulnSum.CriticalFixable,
			UpdateAvailable:     updateAvailable,
		})
	}

	for _, ref := range stackImages {
		repo, tag := podmanSplitRef(ref)
		if tag == "<none>" {
			// no tag in compose means podman uses latest, so match against that and pull it instead of <none>
			tag = "latest"
		}
		if present[repo+":"+tag] {
			continue
		}
		rows = append(rows, podmanImageRow{
			Repository:    repo,
			Tag:           tag,
			NotDownloaded: true,
		})
	}

	return rows
}

// podman volume ls as rows
func podmanListVolumes() []podmanVolumeRow {
	out, err := podmanRunRun("volume", "ls", "--format", "json")
	if err != nil {
		return []podmanVolumeRow{}
	}
	var raw []map[string]interface{}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return []podmanVolumeRow{}
	}

	rows := make([]podmanVolumeRow, 0, len(raw))
	for _, item := range raw {
		rows = append(rows, podmanVolumeRow{
			Name:       podmanStringField(item, "Name"),
			Driver:     podmanStringField(item, "Driver"),
			Mountpoint: podmanStringField(item, "Mountpoint"),
			Created:    podmanFormatCreated(item["CreatedAt"]),
		})
	}
	return rows
}

// podman network ls as rows
func podmanListNetworks() []podmanNetworkRow {
	out, err := podmanRunRun("network", "ls", "--format", "json")
	if err != nil {
		return []podmanNetworkRow{}
	}
	var raw []map[string]interface{}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return []podmanNetworkRow{}
	}

	rows := make([]podmanNetworkRow, 0, len(raw))
	for _, item := range raw {
		subnet := ""
		subnetsRaw, ok := item["Subnets"].([]interface{})
		if !ok {
			subnetsRaw, _ = item["subnets"].([]interface{})
		}
		if subnetsRaw != nil {
			var parts []string
			for _, s := range subnetsRaw {
				if sub, ok := s.(map[string]interface{}); ok {
					if v := podmanStringField(sub, "subnet", "Subnet"); v != "" {
						parts = append(parts, v)
					}
				}
			}
			subnet = strings.Join(parts, ", ")
		}
		created := item["Created"]
		if created == nil {
			created = item["created"]
		}
		rows = append(rows, podmanNetworkRow{
			ID:      podmanShortID(podmanStringField(item, "Id", "ID", "id")),
			Name:    podmanStringField(item, "Name", "name"),
			Driver:  podmanStringField(item, "Driver", "driver"),
			Subnet:  subnet,
			Created: podmanFormatCreated(created),
		})
	}
	return rows
}

type podmanDiskUsageRow struct {
	Type             string
	Total            int
	Active           int
	Size             string
	SizeBytes        float64 // raw value backing Size, for numeric sort
	Reclaimable      string
	ReclaimableBytes float64 // raw value backing Reclaimable, for numeric sort
}

// podman system df for root only, the Images row is the whole shared store since images are shared but containers and volumes are root's only, empty on failure
func podmanSystemDiskUsage() []podmanDiskUsageRow {
	out, err := podmanDiskUsageRun()
	if err != nil {
		return []podmanDiskUsageRow{}
	}
	raw := podmanParseDiskUsageJSON(out)
	if raw == nil {
		return []podmanDiskUsageRow{}
	}

	rows := make([]podmanDiskUsageRow, 0, len(raw))
	for _, item := range raw {
		total, _ := item["Total"].(float64)
		active, _ := item["Active"].(float64)
		size := podmanStringField(item, "Size")
		reclaimable := podmanStringField(item, "Reclaimable")
		// 4.4+ has RawSize/RawReclaimable next to the formatted strings, 4.3 puts the raw numbers in Size/Reclaimable
		sizeBytes, okSize := item["RawSize"].(float64)
		reclaimableBytes, _ := item["RawReclaimable"].(float64)
		if !okSize {
			sizeBytes, okSize = item["Size"].(float64)
			reclaimableBytes, _ = item["Reclaimable"].(float64)
		}
		if okSize {
			size = podmanFormatSize(sizeBytes)
			reclaimable = podmanFormatReclaimable(reclaimableBytes, sizeBytes)
		}
		typ := podmanStringField(item, "Type")
		if typ == "Local Volumes" {
			typ = "Local volumes"
		}
		rows = append(rows, podmanDiskUsageRow{
			Type:             typ,
			Total:            int(total),
			Active:           int(active),
			Size:             size,
			SizeBytes:        sizeBytes,
			Reclaimable:      reclaimable,
			ReclaimableBytes: reclaimableBytes,
		})
	}
	return rows
}

// system df walks the whole store and takes seconds, so it runs at idle priority, swapped in tests
var podmanDiskUsageRun = func() (string, error) {
	name, args := lowPrio(true, "podman", "system", "df", "--format", "json")
	var out bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stdout = &out
	err := cmd.Run()
	return out.String(), err
}

// podman info takes about 0.7s, a minute old is fine for the info tab
var podmanInfoCache = ttlCache[string]{ttl: time.Minute}

// disk usage tab loads it on open, image pulls and deletes reset it
var podmanDiskUsageCache = ttlCache[[]podmanDiskUsageRow]{ttl: 5 * time.Minute}

// ServePodmanDiskUsage handles GET /services/podman/disk-usage, the tab fetches it so the page doesn't wait on system df
func (p *Podman) ServePodmanDiskUsage(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, podmanDiskUsageCache.get(podmanSystemDiskUsage))
}

// podmanParseDiskUsageJSON reads podman system df, an array on 4.4+, one object per line on 4.3 (Debian 12), nil otherwise
func podmanParseDiskUsageJSON(out string) []map[string]interface{} {
	var raw []map[string]interface{}
	if err := json.Unmarshal([]byte(out), &raw); err == nil {
		return raw
	}
	raw = nil
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item map[string]interface{}
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			return nil
		}
		raw = append(raw, item)
	}
	return raw
}

// podmanFormatReclaimable renders e.g. "4.11 GB (59%)", leaving off the percent when there's nothing to reclaim.
func podmanFormatReclaimable(reclaimable, size float64) string {
	s := podmanFormatSize(reclaimable)
	if reclaimable > 0 && size > 0 {
		s += fmt.Sprintf(" (%d%%)", int(reclaimable/size*100+0.5))
	}
	return s
}

// ServePodman handles GET /server/podman.
func (p *Podman) ServePodman(w http.ResponseWriter, r *http.Request) {
	// each podman call is its own process, run them side by side
	var (
		info     string
		images   []podmanImageRow
		volumes  []podmanVolumeRow
		networks []podmanNetworkRow
		wg       sync.WaitGroup
	)
	wg.Go(func() { info = podmanInfoCache.get(podmanInfoText) })
	wg.Go(func() { images = podmanListImages(podmanImageUsageCounts(p.MySQL), podmanStackImages()) })
	wg.Go(func() { volumes = podmanListVolumes() })
	wg.Go(func() { networks = podmanListNetworks() })
	wg.Wait()
	webtemplates.Render(w, "server_podman.html", mergeChrome(map[string]interface{}{
		"Info":      info,
		"InfoView":  podmanInfoOverviewFrom(info),
		"Images":    images,
		"Volumes":   volumes,
		"Networks":  networks,
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, p.Sessions),
	}, r, "Podman"))
}

// root's overlay.imagestore from podman info, plain rmi can hit the read-only additionalimagestores view of it and fail with "cannot remove read-only image", "" when there's no split store
func podmanSharedImageStoreRoot() string {
	out, err := podmanRunRun("info", "--format", "json")
	if err != nil {
		return ""
	}
	var info map[string]interface{}
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		return ""
	}
	store, _ := info["store"].(map[string]interface{})
	graphOptions, _ := store["graphOptions"].(map[string]interface{})
	imagestore, _ := graphOptions["overlay.imagestore"].(string)
	return imagestore
}

// swapped in tests, redoes install.sh's permission fix on the shared store since podman rewrites files like layers.json owner-only on every pull or delete and users' rootless podman then can't read it
var podmanFixSharedStorePermissionsRun = func(root string) {
	if root == "" {
		return
	}
	_ = exec.Command("chmod", "-R", "o+rX", root).Run()
	if out, err := exec.Command("find", root, "-name", "*.lock").Output(); err == nil {
		for _, lock := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if lock != "" {
				_ = exec.Command("chmod", "o+rw", lock).Run()
			}
		}
	}
	if _, err := exec.LookPath("restorecon"); err == nil {
		_ = exec.Command("restorecon", "-R", root).Run()
	}
}

// swapped in tests, delete goes to --root <shared> first because of the read-only view, falls back to plain rmi on "image not known" for images only in root's store, and always fixes shared store permissions after
var podmanDeleteImageRun = func(id string) (string, error) {
	root := podmanSharedImageStoreRoot()
	var out string
	var err error
	if root != "" {
		out, err = podmanRunRun("--root", root, "rmi", id)
		if err != nil && strings.Contains(out, "image not known") {
			out, err = podmanRunRun("rmi", id)
		}
	} else {
		out, err = podmanRunRun("rmi", id)
	}
	podmanFixSharedStorePermissionsRun(root)
	return out, err
}

// users' rootless podman only sees the shared store, a pull into root's own graphroot never reached their containers
var podmanPullImageRun = func(ref string) (string, error) {
	root := podmanSharedImageStoreRoot()
	var out string
	var err error
	if root != "" {
		out, err = podmanRunRun("--root", root, "pull", ref)
	} else {
		out, err = podmanRunRun("pull", ref)
	}
	podmanFixSharedStorePermissionsRun(root)
	return out, err
}

// podmanUpdateStatus is one repository:tag's last-checked update state.
type podmanUpdateStatus struct {
	Available bool
	CheckedAt time.Time
}

// update check results by repo:tag, only filled on demand and in memory, a restart just shows everything unchecked again
var (
	podmanUpdateStatusMu    sync.Mutex
	podmanUpdateStatusCache = map[string]podmanUpdateStatus{}
)

// copy of the cache so podmanListImages doesn't hold the lock while building the table
func podmanUpdateStatusSnapshot() map[string]podmanUpdateStatus {
	podmanUpdateStatusMu.Lock()
	defer podmanUpdateStatusMu.Unlock()
	snap := make(map[string]podmanUpdateStatus, len(podmanUpdateStatusCache))
	for k, v := range podmanUpdateStatusCache {
		snap[k] = v
	}
	return snap
}

// podmanVulnDetail is one HIGH/CRITICAL finding from a Trivy scan.
type podmanVulnDetail struct {
	ID               string `json:"id"` // e.g. CVE-2024-12345
	Package          string `json:"package"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version"` // empty if no fix is published yet
	Status           string `json:"status"`        // trivy's fixed, affected, fix_deferred, will_not_fix...
	Severity         string `json:"severity"`
	Title            string `json:"title"`
	URL              string `json:"url"`
}

// podmanVulnPkg is one package a CVE was found in
type podmanVulnPkg struct {
	Package          string `json:"package"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version"`
	Status           string `json:"status"`
}

// podmanVulnCVE is one CVE with every package it shows up in, fixable when any of them has a fixed version
type podmanVulnCVE struct {
	ID       string          `json:"id"`
	Severity string          `json:"severity"`
	Title    string          `json:"title"`
	URL      string          `json:"url"`
	Fixable  bool            `json:"fixable"`
	Packages []podmanVulnPkg `json:"packages"`
}

type podmanVulnSummary struct {
	Unique          int `json:"unique"`
	Fixable         int `json:"fixable"`
	NoFix           int `json:"no_fix"`
	CriticalFixable int `json:"critical_fixable"`
	Findings        int `json:"findings"`
}

// podmanGroupVulns folds trivy's one-row-per-package list into one row per CVE, fixable ones first then critical first
func podmanGroupVulns(details []podmanVulnDetail) ([]podmanVulnCVE, podmanVulnSummary) {
	byID := map[string]*podmanVulnCVE{}
	var order []string
	for _, d := range details {
		c, ok := byID[d.ID]
		if !ok {
			c = &podmanVulnCVE{ID: d.ID, Severity: d.Severity, Title: d.Title, URL: d.URL}
			byID[d.ID] = c
			order = append(order, d.ID)
		}
		if d.Severity == "CRITICAL" {
			c.Severity = "CRITICAL"
		}
		if d.FixedVersion != "" {
			c.Fixable = true
		}
		c.Packages = append(c.Packages, podmanVulnPkg{d.Package, d.InstalledVersion, d.FixedVersion, d.Status})
	}
	out := make([]podmanVulnCVE, 0, len(order))
	sum := podmanVulnSummary{Findings: len(details)}
	for _, id := range order {
		c := *byID[id]
		out = append(out, c)
		sum.Unique++
		if c.Fixable {
			sum.Fixable++
			if c.Severity == "CRITICAL" {
				sum.CriticalFixable++
			}
		} else {
			sum.NoFix++
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Fixable != out[j].Fixable {
			return out[i].Fixable
		}
		if (out[i].Severity == "CRITICAL") != (out[j].Severity == "CRITICAL") {
			return out[i].Severity == "CRITICAL"
		}
		return out[i].ID > out[j].ID
	})
	return out, sum
}

// last HIGH+CRITICAL scan result for a repo:tag
type podmanVulnStatus struct {
	Count     int
	Details   []podmanVulnDetail
	CheckedAt time.Time
}

// scan results by repo:tag, on demand and in memory like podmanUpdateStatusCache
var (
	podmanVulnStatusMu    sync.Mutex
	podmanVulnStatusCache = map[string]podmanVulnStatus{}
)

// copy of the cache so podmanListImages doesn't hold the lock while building the table
func podmanVulnStatusSnapshot() map[string]podmanVulnStatus {
	podmanVulnStatusMu.Lock()
	defer podmanVulnStatusMu.Unlock()
	snap := make(map[string]podmanVulnStatus, len(podmanVulnStatusCache))
	for k, v := range podmanVulnStatusCache {
		snap[k] = v
	}
	return snap
}

// root podman's REST socket for Trivy's --podman-host, otherwise it tries Docker first and fails, var for tests
var PodmanTrivySocketPath = "/run/podman/podman.sock"

// trivyInstalled reports whether the trivy binary is on PATH.
var trivyInstalled = func() bool {
	_, err := exec.LookPath("trivy")
	return err == nil
}

// installs Trivy to /usr/local/bin/trivy with its official script, swapped in tests
var trivyInstallRun = func() error {
	cmd := exec.Command("sh", "-c", "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("trivy install failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// installs Trivy on first use since the UI has no install step, the first scan just does it, swapped in tests
var podmanEnsureTrivyRun = func() error {
	if trivyInstalled() {
		return nil
	}
	return trivyInstallRun()
}

// trivy unpacks each image into TMPDIR, /tmp is tmpfs on many servers so a big image filled RAM and a killed scan left it there
var PodmanTrivyTmpDir = "/var/tmp/openadmin-trivy"

var podmanCheckImageVulnerabilitiesRun = func(ref string) (details []podmanVulnDetail, err error) {
	if err := os.MkdirAll(PodmanTrivyTmpDir, 0700); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(PodmanTrivyTmpDir, "scan-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	args := []string{"trivy", "image",
		"--scanners", "vuln",
		"--image-src", "podman",
		"--podman-host", PodmanTrivySocketPath,
		"--format", "json",
		"--severity", "HIGH,CRITICAL",
		// one image at a time and low priority, a scan all shouldn't starve the sites
		"--parallel", "1",
		"--quiet",
		ref,
	}
	name, lowArgs := lowPrio(true, args[0], args[1:]...)
	cmd := exec.Command(name, lowArgs...)
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp)
	// trivy prints DB download progress and warnings to stderr even on success, parse stdout only
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if runErr := cmd.Run(); runErr != nil {
		return nil, runErr
	}
	return podmanParseHighCriticalVulns(stdout.Bytes())
}

// podmanParseHighCriticalVulns pulls HIGH and CRITICAL findings from trivy JSON, the severity filter just doubles --severity
func podmanParseHighCriticalVulns(reportJSON []byte) ([]podmanVulnDetail, error) {
	var report struct {
		Results []struct {
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				FixedVersion     string `json:"FixedVersion"`
				Status           string `json:"Status"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
				PrimaryURL       string `json:"PrimaryURL"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		return nil, err
	}
	details := []podmanVulnDetail{}
	for _, result := range report.Results {
		for _, v := range result.Vulnerabilities {
			if v.Severity != "HIGH" && v.Severity != "CRITICAL" {
				continue
			}
			details = append(details, podmanVulnDetail{
				ID:               v.VulnerabilityID,
				Package:          v.PkgName,
				InstalledVersion: v.InstalledVersion,
				FixedVersion:     v.FixedVersion,
				Status:           v.Status,
				Severity:         v.Severity,
				Title:            v.Title,
				URL:              v.PrimaryURL,
			})
		}
	}
	return details, nil
}

// digest of the os/arch sub-manifest, for a plain manifest it's the sha256 of the bytes since manifests don't hold their own digest
func podmanManifestDigestForPlatform(manifestJSON []byte, os, arch string) (string, error) {
	var doc map[string]interface{}
	if err := json.Unmarshal(manifestJSON, &doc); err != nil {
		return "", err
	}
	manifests, ok := doc["manifests"].([]interface{})
	if !ok {
		sum := sha256.Sum256(manifestJSON)
		return "sha256:" + hex.EncodeToString(sum[:]), nil
	}
	for _, m := range manifests {
		entry, ok := m.(map[string]interface{})
		if !ok {
			continue
		}
		platform, _ := entry["platform"].(map[string]interface{})
		entryOS, _ := platform["os"].(string)
		entryArch, _ := platform["architecture"].(string)
		if entryOS == os && entryArch == arch {
			digest, _ := entry["digest"].(string)
			if digest == "" {
				return "", fmt.Errorf("manifest entry for %s/%s has no digest", os, arch)
			}
			return digest, nil
		}
	}
	return "", fmt.Errorf("no manifest entry for platform %s/%s", os, arch)
}

// compares local and registry manifest digests, manifest inspect is a small fetch but still network, so only on Check clicks and never on page load, swapped in tests
var podmanCheckImageUpdateRun = func(ref string) (available bool, err error) {
	localOut, err := podmanRunRunStdout("image", "inspect", ref, "--format", "{{.Digest}}|{{.Os}}|{{.Architecture}}|{{range .RepoDigests}}{{.}} {{end}}")
	if err != nil {
		return false, err
	}
	parts := strings.SplitN(strings.TrimSpace(localOut), "|", 4)
	if len(parts) < 3 || parts[0] == "" {
		return false, fmt.Errorf("could not determine local image digest for %s", ref)
	}
	localDigest, localOS, localArch := parts[0], parts[1], parts[2]
	// .Digest can be the whole manifest list's, the platform one we compare against is then only in RepoDigests
	known := map[string]bool{localDigest: true}
	if len(parts) == 4 {
		for _, rd := range strings.Fields(parts[3]) {
			if i := strings.LastIndex(rd, "@"); i != -1 {
				known[rd[i+1:]] = true
			}
		}
	}

	remoteOut, err := podmanRunRunStdout("manifest", "inspect", ref)
	if err != nil {
		return false, err
	}
	remoteDigest, err := podmanManifestDigestForPlatform([]byte(remoteOut), localOS, localArch)
	if err != nil {
		return false, err
	}
	return !known[remoteDigest], nil
}

// recheck usage right before deleting, root's podman can't see users' rootless containers on the same shared image
func (p *Podman) podmanDeleteImageIfUnused(id string) (string, error) {
	if u := podmanImageUsageCounts(p.MySQL)[id]; u != nil && (u.System > 0 || u.User > 0) {
		return "", fmt.Errorf("image is still in use by %d system and %d user container(s)", u.System, u.User)
	}
	if err := podmanSharedLayerGuardRun(p.MySQL, id); err != nil {
		return "", err
	}
	return podmanDeleteImageRun(id)
}

// in flight delete by image id or pull by repo:tag, goroutine plus polling like pendingServiceActions so a big pull doesn't block the request
var (
	pendingPodmanImageActionsMu sync.Mutex
	pendingPodmanImageActions   = map[string]*podmanImageActionResult{}
)

type podmanImageActionResult struct {
	Done    bool   `json:"done"`
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// delete takes the full id, pull takes repo:tag which also covers stack images not downloaded yet, running containers keep their content until recreated
func (p *Podman) ServePodmanImageAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	id := r.PathValue("id")

	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "id is required")
		return
	}
	if action != "delete" && action != "pull" {
		writeJSONError(w, http.StatusBadRequest, "Invalid action. Use delete or pull.")
		return
	}

	result := &podmanImageActionResult{}
	pendingPodmanImageActionsMu.Lock()
	pendingPodmanImageActions[id] = result
	pendingPodmanImageActionsMu.Unlock()

	go func() {
		var out string
		var err error
		var successMsg, failMsg string
		if action == "delete" {
			out, err = p.podmanDeleteImageIfUnused(id)
			successMsg = "Image removed."
			failMsg = "Failed to remove image"
		} else {
			out, err = podmanPullImageRun(id)
			successMsg = "Pulled " + id + ". Running containers still use their original image content -- pull is done; now stop/remove and re-create (down/up) the containers using this image to actually apply the update."
			failMsg = "Failed to pull " + id
		}
		podmanDiskUsageCache.reset()

		pendingPodmanImageActionsMu.Lock()
		result.Done = true
		if err != nil {
			msg := strings.TrimSpace(out)
			if msg == "" {
				msg = err.Error()
			}
			result.Success = false
			result.Message = failMsg + ": " + msg
		} else {
			result.Success = true
			result.Message = successMsg
		}
		pendingPodmanImageActionsMu.Unlock()
	}()

	writeJSON(w, map[string]bool{"scheduled": true})
}

// the images tab polls this after a delete or pull to swap the wait toast for the result
func (p *Podman) ServePodmanImageActionStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")

	pendingPodmanImageActionsMu.Lock()
	result, ok := pendingPodmanImageActions[id]
	var resp podmanImageActionResult
	if ok {
		resp = *result
	} else {
		resp = podmanImageActionResult{Done: true, Success: false, Message: "No action was recorded for this image. Please refresh and try again."}
	}
	pendingPodmanImageActionsMu.Unlock()

	writeJSON(w, resp)
}

// one quick digest check for a row's Check button, no polling needed, result goes into podmanUpdateStatusCache for the next render
func (p *Podman) ServePodmanImageCheckUpdate(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("ref")
	if ref == "" {
		writeJSONError(w, http.StatusBadRequest, "ref is required")
		return
	}

	available, err := podmanCheckImageUpdateRun(ref)
	if err != nil {
		writeJSON(w, map[string]interface{}{"error": err.Error()})
		return
	}

	podmanUpdateStatusMu.Lock()
	podmanUpdateStatusCache[ref] = podmanUpdateStatus{Available: available, CheckedAt: time.Now()}
	podmanUpdateStatusMu.Unlock()

	writeJSON(w, map[string]interface{}{"available": available})
}

// progress for Download all and Delete unused, one bulk action at a time so a single pointer instead of a map
type podmanBulkActionResult struct {
	Done      bool     `json:"done"`
	Total     int      `json:"total"`
	Completed int      `json:"completed"`
	Current   string   `json:"current"`
	Failed    []string `json:"failed"`
	Message   string   `json:"message"`
}

var (
	pendingPodmanBulkMu sync.Mutex
	pendingPodmanBulk   *podmanBulkActionResult
)

// pull-missing, delete-unused and check-updates run one by one in the background instead of a burst of podman or registry calls, the browser polls ServePodmanImagesBulkStatus
func (p *Podman) ServePodmanImagesBulkAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action != "pull-missing" && action != "delete-unused" && action != "check-updates" && action != "check-vulnerabilities" {
		writeJSONError(w, http.StatusBadRequest, "Invalid action. Use pull-missing, delete-unused, check-updates, or check-vulnerabilities.")
		return
	}

	images := podmanListImages(podmanImageUsageCounts(p.MySQL), podmanStackImages())

	var refs []string
	switch action {
	case "pull-missing":
		for _, row := range images {
			if row.NotDownloaded {
				refs = append(refs, row.Repository+":"+row.Tag)
			}
		}
	case "delete-unused":
		for _, row := range images {
			if !row.NotDownloaded && row.SystemContainers == 0 && row.UserContainers == 0 {
				refs = append(refs, row.FullID)
			}
		}
	case "check-updates", "check-vulnerabilities":
		for _, row := range images {
			if !row.NotDownloaded && row.Repository != "<none>" && row.Tag != "<none>" {
				refs = append(refs, row.Repository+":"+row.Tag)
			}
		}
	}

	result := &podmanBulkActionResult{Total: len(refs)}
	pendingPodmanBulkMu.Lock()
	pendingPodmanBulk = result
	pendingPodmanBulkMu.Unlock()

	go func() {
		if action == "check-vulnerabilities" && len(refs) > 0 {
			pendingPodmanBulkMu.Lock()
			result.Current = "Installing Trivy…"
			pendingPodmanBulkMu.Unlock()
			if err := podmanEnsureTrivyRun(); err != nil {
				pendingPodmanBulkMu.Lock()
				result.Done = true
				result.Current = ""
				result.Message = "Failed to install Trivy: " + err.Error()
				pendingPodmanBulkMu.Unlock()
				return
			}
		}

		updatesAvailable := 0
		vulnerableImages := 0
		// shared images blocked only by a root store image built on them get retried once that one is gone
		var blocked []string
		for _, ref := range refs {
			pendingPodmanBulkMu.Lock()
			result.Current = ref
			pendingPodmanBulkMu.Unlock()

			var err error
			switch action {
			case "pull-missing":
				_, err = podmanPullImageRun(ref)
			case "delete-unused":
				_, err = p.podmanDeleteImageIfUnused(ref)
				if errors.Is(err, errPodmanSharedLayerInUse) {
					blocked = append(blocked, ref)
					pendingPodmanBulkMu.Lock()
					result.Completed++
					pendingPodmanBulkMu.Unlock()
					continue
				}
			case "check-updates":
				var available bool
				available, err = podmanCheckImageUpdateRun(ref)
				if err == nil {
					podmanUpdateStatusMu.Lock()
					podmanUpdateStatusCache[ref] = podmanUpdateStatus{Available: available, CheckedAt: time.Now()}
					podmanUpdateStatusMu.Unlock()
					if available {
						updatesAvailable++
					}
				}
			case "check-vulnerabilities":
				var details []podmanVulnDetail
				details, err = podmanCheckImageVulnerabilitiesRun(ref)
				if err == nil {
					podmanVulnStatusMu.Lock()
					podmanVulnStatusCache[ref] = podmanVulnStatus{Count: len(details), Details: details, CheckedAt: time.Now()}
					podmanVulnStatusMu.Unlock()
					if len(details) > 0 {
						vulnerableImages++
					}
				}
			}

			pendingPodmanBulkMu.Lock()
			result.Completed++
			if err != nil {
				result.Failed = append(result.Failed, ref)
			}
			pendingPodmanBulkMu.Unlock()
		}

		for len(blocked) > 0 {
			var still []string
			for _, ref := range blocked {
				pendingPodmanBulkMu.Lock()
				result.Current = ref
				pendingPodmanBulkMu.Unlock()
				if _, err := p.podmanDeleteImageIfUnused(ref); err != nil {
					still = append(still, ref)
				}
			}
			if len(still) == len(blocked) {
				break
			}
			blocked = still
		}
		podmanDiskUsageCache.reset()
		pendingPodmanBulkMu.Lock()
		result.Failed = append(result.Failed, blocked...)
		result.Done = true
		result.Current = ""
		succeeded := result.Total - len(result.Failed)
		switch action {
		case "pull-missing":
			result.Message = fmt.Sprintf("Pulled %d/%d images.", succeeded, result.Total)
		case "delete-unused":
			result.Message = fmt.Sprintf("Removed %d/%d unused images.", succeeded, result.Total)
		case "check-updates":
			result.Message = fmt.Sprintf("Checked %d/%d images -- %d update(s) available.", succeeded, result.Total, updatesAvailable)
		case "check-vulnerabilities":
			result.Message = fmt.Sprintf("Checked %d/%d images -- %d image(s) have known HIGH/CRITICAL vulnerabilities.", succeeded, result.Total, vulnerableImages)
		}
		pendingPodmanBulkMu.Unlock()
	}()

	writeJSON(w, map[string]interface{}{"scheduled": true, "total": len(refs)})
}

// ServePodmanImagesBulkStatus handles GET /services/podman/images/bulk-status.
func (p *Podman) ServePodmanImagesBulkStatus(w http.ResponseWriter, r *http.Request) {
	pendingPodmanBulkMu.Lock()
	defer pendingPodmanBulkMu.Unlock()
	if pendingPodmanBulk == nil {
		writeJSON(w, podmanBulkActionResult{Done: true, Message: "No bulk action has run yet."})
		return
	}
	writeJSON(w, *pendingPodmanBulk)
}

// cached Trivy results for one ref from the last scan, never starts one
func (p *Podman) ServePodmanImageVulnerabilities(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("ref")
	if ref == "" {
		writeJSONError(w, http.StatusBadRequest, "ref is required")
		return
	}

	podmanVulnStatusMu.Lock()
	st, ok := podmanVulnStatusCache[ref]
	podmanVulnStatusMu.Unlock()
	if !ok {
		writeJSON(w, map[string]interface{}{"checked": false, "details": []podmanVulnDetail{}})
		return
	}
	cves, sum := podmanGroupVulns(st.Details)
	podmanUpdateStatusMu.Lock()
	upd, updChecked := podmanUpdateStatusCache[ref]
	podmanUpdateStatusMu.Unlock()
	writeJSON(w, map[string]interface{}{
		"checked": true, "details": st.Details, "cves": cves, "summary": sum,
		"checked_at": st.CheckedAt.UTC().Format(time.RFC3339), "update_available": updChecked && upd.Available,
	})
}
