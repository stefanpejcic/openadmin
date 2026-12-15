package server

import (
	"encoding/json"
	"net/http"
)

// what the temporary root handler reports until real routes are ported
type PlaceholderStatus struct {
	DevMode bool   `json:"dev_mode"`
	Domain  string `json:"domain,omitempty"`
	IP      string `json:"ip,omitempty"`
	Port    int    `json:"port"`
	TLS     bool   `json:"tls"`
}

// one / handler showing bootstrap state, enough to check config, cert discovery and bind mode
func NewPlaceholderMux(status PlaceholderStatus) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(status)
	})
	return mux
}
