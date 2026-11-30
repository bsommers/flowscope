// probe: compound-append-str
package probes

import (
	"net/http"
	"os/exec"
)

func handleP14(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := "ping -c 1 "
	cmd += host
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
