// probe: control-concat
package probes

import (
	"net/http"
	"os/exec"
)

func handleP01(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := "ping -c 1 " + host
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
