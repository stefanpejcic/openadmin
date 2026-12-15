package handlers

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Deleting an email account keeps its mailbox data unless "Also permanently delete all stored emails" is checked,
// so the data stays in <storage>/<domain>/<mailbox> without an account. The accounts page lists these folders
// next to the accounts, and only a full admin can delete them.

// emailOrphan is one mailbox folder that has no account in postfix-accounts.cf
type emailOrphan struct {
	Email    string // mailbox@domain, from the folder names
	Root     string // directory the delete is confined to, the storage location or the owner's home
	Rel      string // the mailbox folder under Root
	Bytes    int64
	Modified time.Time
}

var (
	emailOrphansMu      sync.Mutex
	emailOrphansCache   []emailOrphan
	emailOrphansKey     string
	emailOrphansFetched time.Time
)

const emailOrphansTTL = 5 * time.Minute

// emailHomesGlob is where mail lives when email_storage_location is user_dir, a var so tests can point it elsewhere
var emailHomesGlob = "/home/*/mail"

// mailboxNameOK is one plain path segment: no slashes, not . or .., no hidden or option-looking names
func mailboxNameOK(s string) bool {
	return s != "" && len(s) <= 255 && !strings.ContainsAny(s, "/\\\x00") && !strings.HasPrefix(s, ".") && !strings.HasPrefix(s, "-")
}

// emailOrphanBases are the directories holding <domain>/<mailbox> folders: the storage location, or every user's ~/mail
func emailOrphanBases(store string) []string {
	if strings.HasPrefix(store, "/") {
		return []string{filepath.Clean(store)}
	}
	homes, _ := filepath.Glob(emailHomesGlob)
	return homes
}

// rootAndRel splits base/<domain>/<mailbox> into the directory deletes are confined to and the path under it:
// for ~/mail that's the owner's home, so a symlink the user puts anywhere under it can't point a delete outside it
func rootAndRel(userDir bool, base, domain, mailbox string) (string, string) {
	if userDir {
		return filepath.Dir(base), filepath.Join("mail", domain, mailbox)
	}
	return base, filepath.Join(domain, mailbox)
}

// findEmailOrphans lists mailbox folders without an account. Nothing is listed when the account file can't be read
// or has no account, an empty list there would make every mailbox look orphaned.
func findEmailOrphans(store string, accounts []emailQuota, sizes bool) []emailOrphan {
	if len(accounts) == 0 {
		return nil
	}
	have := make(map[string]bool, len(accounts))
	for _, a := range accounts {
		have[strings.ToLower(strings.TrimSpace(a.Email))] = true
	}
	var out []emailOrphan
	userDir := !strings.HasPrefix(store, "/")
	for _, base := range emailOrphanBases(store) {
		domains, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, d := range domains {
			// a symlinked domain or mailbox isn't one the mailserver made, leave it alone
			if !d.IsDir() || d.Type()&fs.ModeSymlink != 0 || !mailboxNameOK(d.Name()) || !strings.Contains(d.Name(), ".") {
				continue
			}
			boxes, err := os.ReadDir(filepath.Join(base, d.Name()))
			if err != nil {
				continue
			}
			for _, b := range boxes {
				if !b.IsDir() || b.Type()&fs.ModeSymlink != 0 || !mailboxNameOK(b.Name()) {
					continue
				}
				email := strings.ToLower(b.Name() + "@" + d.Name())
				if have[email] {
					continue
				}
				root, rel := rootAndRel(userDir, base, d.Name(), b.Name())
				o := emailOrphan{Email: email, Root: root, Rel: rel}
				if sizes {
					o.Bytes, o.Modified = dirUsage(filepath.Join(root, rel))
				}
				out = append(out, o)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

// dirUsage adds up the file sizes under dir and finds the newest change, without following symlinks
func dirUsage(dir string) (int64, time.Time) {
	var total int64
	var newest time.Time
	filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, err := d.Info(); err == nil {
			if d.Type().IsRegular() {
				total += info.Size()
			}
			if info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
		return nil
	})
	return total, newest
}

// cachedEmailOrphans reuses the list until the account files change or the TTL passes, adding up big maildirs on every page load is slow
func cachedEmailOrphans() []emailOrphan {
	key := emailAccountsCacheKey() + strings.TrimSpace(getEmailStorageLocation())
	emailOrphansMu.Lock()
	defer emailOrphansMu.Unlock()
	if key == emailOrphansKey && time.Since(emailOrphansFetched) < emailOrphansTTL {
		return emailOrphansCache
	}
	emailOrphansCache = findEmailOrphans(strings.TrimSpace(getEmailStorageLocation()), emailAccountsFromFile(), true)
	emailOrphansKey, emailOrphansFetched = key, time.Now()
	return emailOrphansCache
}

func resetEmailOrphansCache() {
	emailOrphansMu.Lock()
	defer emailOrphansMu.Unlock()
	emailOrphansCache, emailOrphansKey, emailOrphansFetched = nil, "", time.Time{}
}

// fmtOrphanSize is a size for people, "4.2 GB"
func fmtOrphanSize(b int64) string {
	v, units := float64(b), []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	n := fmt.Sprintf("%.1f", v)
	if i == 0 {
		n = fmt.Sprintf("%d", b)
	}
	return n + " " + units[i]
}

// ServeDeleteEmailOrphans handles POST /emails/api/orphan-delete {"emails": [...]}: deletes the stored emails of mailboxes
// that have no account, checked again against the account file right before each delete
func (e *Emails) ServeDeleteEmailOrphans(w http.ResponseWriter, r *http.Request) {
	if scopeFor(r, e.MySQL) != nil {
		writeJSONMessage(w, http.StatusForbidden, "Only an administrator can delete mailboxes without an account.")
		return
	}
	var body struct {
		Emails []string `json:"emails"`
	}
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body)
	if len(body.Emails) == 0 {
		writeJSONMessage(w, http.StatusBadRequest, "No emails provided.")
		return
	}
	// a fresh list, not the cached one: an account created since the page loaded keeps its emails
	accounts := emailAccountsFromFile()
	if len(accounts) == 0 {
		writeJSONMessage(w, http.StatusInternalServerError, "Could not read the email accounts, nothing was deleted.")
		return
	}
	orphans := map[string]emailOrphan{}
	for _, o := range findEmailOrphans(strings.TrimSpace(getEmailStorageLocation()), accounts, false) {
		orphans[o.Email] = o
	}
	var failed []string
	deleted := 0
	for _, email := range body.Emails {
		o, ok := orphans[strings.ToLower(strings.TrimSpace(email))]
		if !ok {
			failed = append(failed, email+": not a mailbox without an account")
			continue
		}
		root, err := os.OpenRoot(o.Root)
		if err != nil {
			failed = append(failed, email+": "+err.Error())
			continue
		}
		err = root.RemoveAll(o.Rel)
		root.Close()
		if err != nil {
			failed = append(failed, email+": "+err.Error())
			continue
		}
		deleted++
	}
	resetEmailOrphansCache()
	if len(failed) > 0 {
		writeJSONMessage(w, http.StatusInternalServerError, fmt.Sprintf("Deleted %d, failed: %s", deleted, strings.Join(failed, "; ")))
		return
	}
	writeJSON(w, map[string]string{"message": fmt.Sprintf("Deleted the stored emails of %d mailbox(es).", deleted)})
}

// emailOrphanRows is what the accounts page's "mailboxes without an account" list shows, empty for a reseller
func (e *Emails) emailOrphanRows(r *http.Request, owners map[string]string) []map[string]any {
	rows := []map[string]any{}
	if scopeFor(r, e.MySQL) != nil {
		return rows
	}
	for _, o := range cachedEmailOrphans() {
		modified := ""
		if !o.Modified.IsZero() {
			modified = o.Modified.Format("2006-01-02")
		}
		rows = append(rows, map[string]any{"email": o.Email, "size": fmtOrphanSize(o.Bytes), "bytes": o.Bytes, "modified": modified, "owner": owners[emailDomainOf(o.Email)]})
	}
	return rows
}

// ServeEmailOrphans handles GET /emails/api/orphans, the list again after a delete
func (e *Emails) ServeEmailOrphans(w http.ResponseWriter, r *http.Request) {
	if scopeFor(r, e.MySQL) != nil {
		writeJSONMessage(w, http.StatusForbidden, "Only an administrator can see mailboxes without an account.")
		return
	}
	writeJSON(w, map[string]any{"orphans": e.emailOrphanRows(r, emailDomainOwners(e.MySQL))})
}
