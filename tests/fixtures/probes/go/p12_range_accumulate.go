// probe: range-accumulate
package probes

import (
	"net/http"
	"os/exec"
)

func handleP12(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := "ping -c 1 "
	for _, p := range []string{host} {
		cmd = cmd + p
	}
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
