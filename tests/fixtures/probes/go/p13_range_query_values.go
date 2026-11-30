// probe: range-query-values
package probes

import (
	"net/http"
	"os/exec"
)

func handleP13(w http.ResponseWriter, r *http.Request) {
	for _, h := range r.URL.Query()["host"] {
		exec.Command("sh", "-c", "ping -c 1 "+h).Run()
	}
	w.WriteHeader(http.StatusOK)
}
