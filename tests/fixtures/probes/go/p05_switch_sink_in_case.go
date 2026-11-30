// probe: switch-sink-in-case
package probes

import (
	"net/http"
	"os/exec"
)

func handleP05(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	mode := r.URL.Query().Get("mode")
	switch mode {
	case "run":
		exec.Command("sh", "-c", "ping -c 1 "+host).Run()
	default:
	}
	w.WriteHeader(http.StatusOK)
}
