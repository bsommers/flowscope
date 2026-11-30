// probe: switch-tagless
package probes

import (
	"net/http"
	"os/exec"
)

func handleP04(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	var cmd string
	switch {
	case host != "":
		cmd = "ping -c 1 " + host
	default:
		cmd = "true"
	}
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
