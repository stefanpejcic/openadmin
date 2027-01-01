package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"openadmin/internal/auth"
)

func TestClusterChangesNeedTheMainAdmin(t *testing.T) {
	c := &Cluster{Sessions: auth.NewManager("test-secret", false)}
	w := httptest.NewRecorder()
	c.SuperAdmin(func(http.ResponseWriter, *http.Request) { t.Error("ran for somebody who isn't the main admin") })(w, httptest.NewRequest("POST", "/server/cluster/invite", nil))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != clusterPath {
		t.Errorf("status %d, location %q", w.Code, w.Header().Get("Location"))
	}
}
