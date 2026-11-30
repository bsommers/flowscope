// probe: compound-two-step
package probes

import (
	"net/http"
	"os/exec"
)

func handleP15(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := ""
	cmd += "ping -c 1 "
	cmd += host
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
