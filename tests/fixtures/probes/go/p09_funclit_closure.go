// probe: funclit-closure
package probes

import (
	"net/http"
	"os/exec"
)

func handleP09(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	build := func() string {
		return "ping -c 1 " + host
	}
	cmd := build()
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
