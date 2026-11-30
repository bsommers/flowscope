// probe: switch-assign
package probes

import (
	"net/http"
	"os/exec"
)

func handleP03(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	mode := r.URL.Query().Get("mode")
	var cmd string
	switch mode {
	case "off":
		cmd = "true"
	default:
		cmd = "ping -c 1 " + host
	}
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
