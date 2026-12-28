package handlers

import (
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// planFormData is for both /plans/new and /plans/{id}, they share the fields
type planFormData struct {
	webtemplates.Chrome
	PlanID        string
	Values        map[string]string
	Saved         map[string]string // what's in the database, empty for a new plan
	Unsaved       bool
	UserCount     int
	Usernames     []string // empty when there are too many to list
	CopyPlans     []paneldb.RowMap
	CopyFrom      map[string]map[string]string // limits of the other plans by id, only for a new plan
	FeatureSets   []string
	OtherPlans    []paneldb.RowMap
	HasEnterprise bool
	// what this server has, empty for resellers
	CPUCores, RAMGB, DiskGB, NICMbit string
	CSRFToken                        string
	Flashes                          []auth.Flash
}

// maxPlanUsersListed is how many names the apply question shows, over that it links to the Users page
const maxPlanUsersListed = 10

var planFormFields = []string{"name", "description", "disk_limit", "inodes_limit", "cpu", "ram", "bandwidth",
	"domains_limit", "websites_limit", "db_limit", "email_limit", "max_email_quota", "max_email_quota_unit",
	"max_hourly_email", "ftp_limit", "feature_set", "upsell_plan_id", "upsell_url"}

var planQuotaRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)\s*([BkKmMgGtT]?)$`)

// splitQuota is 10G as 10 and G, a bare number is in GB
func splitQuota(v string) (string, string) {
	m := planQuotaRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return v, "G"
	}
	switch unit := strings.ToUpper(m[2]); unit {
	case "":
		return m[1], "G"
	case "K":
		return m[1], "k"
	default:
		return m[1], unit
	}
}

// quotaFromForm joins the number and its unit, a unit typed in the number wins
func quotaFromForm(r *http.Request) string {
	v := strings.TrimSpace(r.FormValue("max_email_quota"))
	if v == "" {
		return "0"
	}
	m := planQuotaRe.FindStringSubmatch(v)
	if m == nil {
		return v
	}
	if m[2] != "" {
		n, unit := splitQuota(v)
		return n + unit
	}
	if strings.Trim(m[1], "0.") == "" {
		return "0"
	}
	return m[1] + r.FormValue("max_email_quota_unit")
}

func planValues(plan paneldb.RowMap) map[string]string {
	values := map[string]string{}
	for _, f := range planFormFields {
		if v := plan[f]; v != nil {
			values[f] = fmt.Sprint(v)
		}
	}
	values["disk_limit"] = strings.TrimSuffix(values["disk_limit"], " GB")
	values["ram"] = strings.TrimSuffix(values["ram"], "g")
	values["max_email_quota"], values["max_email_quota_unit"] = splitQuota(values["max_email_quota"])
	return values
}

func planValuesFromForm(r *http.Request) map[string]string {
	values := map[string]string{}
	for _, f := range planFormFields {
		values[f] = r.FormValue(f)
	}
	values["max_email_quota"], values["max_email_quota_unit"] = splitQuota(quotaFromForm(r))
	return values
}

// vars so tests can point them at a fixture
var (
	procNetRoute = "/proc/net/route"
	sysClassNet  = "/sys/class/net"
)

// nicSpeedMbit is the link speed of the card with the default route, empty when the kernel doesn't know it like on most VPSes
func nicSpeedMbit() string {
	raw, err := os.ReadFile(procNetRoute)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		if n, ok := readInt64File(filepath.Join(sysClassNet, f[0], "speed")); ok && n > 0 {
			return strconv.FormatInt(n, 10)
		}
		return ""
	}
	return ""
}

// planForm is what both pages need, the caller adds the rest
func (p *Plans) planForm(r *http.Request, title, planID string, values map[string]string) planFormData {
	user := auth.CurrentUser(r)
	data := planFormData{
		Chrome:        buildChrome(r, title),
		PlanID:        planID,
		Values:        values,
		Saved:         map[string]string{},
		FeatureSets:   fetchFeatureSets(user),
		OtherPlans:    upsellCandidatePlans(p.MySQL, user, planID),
		HasEnterprise: p.hasEnterpriseAccess(),
		CSRFToken:     csrf.Token(r),
	}
	if user.Role != "reseller" {
		data.CPUCores = fmt.Sprint(runtime.NumCPU())
		if total := readMemInfo()["MemTotal"]; total > 0 {
			data.RAMGB = fmt.Sprint(math.Ceil(float64(total) / (1 << 30)))
		}
		data.NICMbit = nicSpeedMbit()
		var st syscall.Statfs_t
		if syscall.Statfs(containerHomeBase, &st) == nil {
			data.DiskGB = fmt.Sprint(st.Blocks * uint64(st.Bsize) >> 30)
		}
	}
	return data
}
