// probe: range-literal-slice
package probes

import (
	"net/http"
	"os/exec"
)

func handleP11(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	for _, h := range []string{host} {
		exec.Command("sh", "-c", "ping -c 1 "+h).Run()
	}
	w.WriteHeader(http.StatusOK)
}
