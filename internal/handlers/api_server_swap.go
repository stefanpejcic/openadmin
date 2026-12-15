// This file implements the JSON REST API's Swap endpoint: the JSON
// counterpart to swap.go's HTML /server/swap page. Reuses the exact same
// plumbing -- only the request/response shape differs.
package handlers

import (
	"net/http"
	"net/url"
	"strconv"
)

// APIServerSwap bundles the /api/server/swap* handlers.
type APIServerSwap struct{}

// ServeSwap handles GET /api/server/swap.
func (a *APIServerSwap) ServeSwap(w http.ResponseWriter, r *http.Request) {
	status := getSwapStatus()
	writeJSON(w, map[string]interface{}{
		"total_mb":            status.TotalMB,
		"used_mb":             status.UsedMB,
		"free_mb":             status.FreeMB,
		"used_percent":        status.UsedPercent,
		"devices":             status.Devices,
		"threshold_percent":   status.ThresholdPercent,
		"managed_file_exists": status.ManagedFileExists,
		"managed_file_path":   SwapFilePath,
		"managed_mb":          status.ManagedMB,
		"available_ram_mb":    status.AvailRAMMB,
		"disk_free_mb":        status.DiskFreeMB,
		"max_mb":              status.MaxMB,
		"can_drop":            status.CanDrop(),
	})
}

// resize with {"size_mb": n} or drop, runs async like podman.go's actions, poll ServeSwapActionStatus
func (a *APIServerSwap) ServeSwapAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	if action == "resize" {
		var body struct {
			SizeMB int64 `json:"size_mb"`
		}
		if !apiDecodeJSONBody(r, &body) {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
			return
		}
		// swap.go reads size_mb from the form, filling both Form and PostForm makes ParseForm a no-op so the value survives
		values := url.Values{"size_mb": {strconv.FormatInt(body.SizeMB, 10)}}
		r.Form = values
		r.PostForm = values
	}

	s := &Swap{}
	s.ServeSwapAction(w, r)
}

// ServeSwapActionStatus handles GET /api/server/swap/action-status.
func (a *APIServerSwap) ServeSwapActionStatus(w http.ResponseWriter, r *http.Request) {
	s := &Swap{}
	s.ServeSwapActionStatus(w, r)
}
