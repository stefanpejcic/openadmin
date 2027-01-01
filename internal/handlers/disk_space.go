package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os/exec"
	"sort"

	"openadmin/internal/config"
	"openadmin/internal/podman"
)

// unusedImages are the images no container uses, neither of the server nor of an account
type unusedImages struct {
	Count int   `json:"count"`
	Bytes int64 `json:"bytes"`
}

// diskSpaceRow is a thing that takes space and the page where something can be done about it
type diskSpaceRow struct {
	Key, Name, Note, Size string
	Href, Action          string
	Links                 []diskSpaceLink
}

type diskSpaceLink struct{ Name, Size, Href string }

// diskSpaceView is the list below the disk on Resource usage
type diskSpaceView struct {
	Measured  string
	Measuring bool
	Rows      []diskSpaceRow
}

// swapped in tests
var diskPodmanRun = func(ctx context.Context, account string, args ...string) (string, error) {
	cmd, err := podman.Command(account, args...)
	if err != nil {
		return "", err
	}
	name, low := lowPrio(true, cmd.Path, cmd.Args[1:]...)
	run := exec.CommandContext(ctx, name, low...)
	run.Env = cmd.Env
	var out bytes.Buffer
	run.Stdout = &out
	err = run.Run()
	return out.String(), err
}

// measureUnusedImages asks one account after the other, nil when it can't tell
func (d *Dashboard) measureUnusedImages(ctx context.Context) *unusedImages {
	var images []map[string]any
	out, err := diskPodmanRun(ctx, "default", "images", "--format", "json")
	if err == nil {
		err = json.Unmarshal([]byte(out), &images)
	}
	if err != nil {
		log.Printf("disk space: images: %v", err)
		return nil
	}
	used := map[string]bool{}
	for _, account := range append([]string{"default"}, podmanUserContexts(d.MySQL)...) {
		var containers []map[string]any
		out, err := diskPodmanRun(ctx, account, "ps", "-a", "--format", "json")
		if err == nil {
			err = json.Unmarshal([]byte(out), &containers)
		}
		if err != nil {
			// without an answer its images would count as unused
			log.Printf("disk space: containers of %s: %v", account, err)
			return nil
		}
		for _, c := range containers {
			used[podmanStringField(c, "ImageID", "Image ID")] = true
		}
	}
	u := &unusedImages{}
	seen := map[string]bool{}
	for _, img := range images {
		id := podmanStringField(img, "Id", "ID")
		if id == "" || used[id] || seen[id] {
			continue
		}
		seen[id] = true
		size, _ := img["Size"].(float64)
		u.Count++
		u.Bytes += int64(size)
	}
	return u
}

// diskSizeText counts like the disk next to it, 1 GB is 1024 MB
func diskSizeText(n int64) string {
	switch b := float64(n); {
	case b >= 1<<40:
		return fmt.Sprintf("%.1f TB", b/(1<<40))
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", b/(1<<30))
	default:
		return fmt.Sprintf("%.0f MB", b/(1<<20))
	}
}

// diskSpace reads only files and sizes that are already there, so the page can have it at once
func (d *Dashboard) diskSpace() diskSpaceView {
	last := readDiskFolders()
	v := diskSpaceView{Measured: last.when(), Measuring: diskFoldersRunning.Load()}

	images := diskSpaceRow{Key: "images", Name: "Unused images", Note: "Not known yet, it needs a measurement.", Href: "/services/podman?tab=images", Action: "Clean up images"}
	if u := last.Images; u != nil {
		images.Note, images.Size = "Every image is used by a container.", diskSizeText(0)
		if u.Count > 0 {
			images.Note = countWord(u.Count, "image that no container uses.", "images that no container uses.") + " What they share with other images stays."
			images.Size = "up to " + diskSizeText(u.Bytes)
		}
	}

	v.Rows = append(v.Rows, images)

	if links, total := d.largestAccounts(3); len(links) > 0 {
		v.Rows = append(v.Rows, diskSpaceRow{Key: "accounts", Name: "Largest accounts", Size: diskSizeText(total), Links: links, Href: "/users?sort=disk&direction=desc", Action: "See accounts"})
	}

	destination := config.Load(BackupsConfigPath).Get("BACKUP", "destination", defaultBackupDestination)
	if list := backupsListArchives(destination); len(list) > 0 && onRootDisk(destination) {
		var total int64
		for _, b := range list {
			total += b.sizeBytes
		}
		v.Rows = append(v.Rows, diskSpaceRow{Key: "backups", Name: "System backups", Size: diskSizeText(total), Href: "/backups/system", Action: "See backups",
			Note: countWord(len(list), "backup", "backups") + ", the oldest from " + list[len(list)-1].When + "."})
	}

	logs := diskSpaceRow{Key: "logs", Name: "Logs", Note: "Not known yet, it needs a measurement.", Href: "/services/logs", Action: "See logs"}
	for _, f := range last.Folders {
		if f.Path == "/var/log" {
			logs.Note, logs.Size = "Everything in /var/log.", diskSizeText(f.Bytes)
		}
	}
	v.Rows = append(v.Rows, logs)
	return v
}

// largestAccounts goes by the last quota report, total is what the listed ones use together
func (d *Dashboard) largestAccounts(limit int) (links []diskSpaceLink, total int64) {
	if d.MySQL == nil {
		return nil, 0
	}
	disk := readDiskUsageAll()
	if len(disk) == 0 {
		return nil, 0
	}
	rows, err := d.MySQL.Query("SELECT username, server FROM users")
	if err != nil {
		log.Printf("disk space: accounts: %v", err)
		return nil, 0
	}
	defer func() { _ = rows.Close() }()
	type account struct {
		name  string
		bytes int64
	}
	var all []account
	for rows.Next() {
		var name, server string
		if rows.Scan(&name, &server) != nil {
			continue
		}
		// the report has kilobytes
		if n := int64(toFloat(disk[server].DiskUsed)) * 1024; n > 0 {
			all = append(all, account{name, n})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].bytes > all[j].bytes })
	for _, a := range all[:min(limit, len(all))] {
		total += a.bytes
		links = append(links, diskSpaceLink{Name: stripSuspendedPrefix(a.name), Size: diskSizeText(a.bytes), Href: "/users/" + a.name})
	}
	return links, total
}
