// probe: compound-tainted-lhs
package probes

import (
	"net/http"
	"os/exec"
)

func handleP16(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	arg := host
	arg += " -W 1"
	cmd := "ping -c 1 " + arg
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
