// probe: funclit-immediate
package probes

import (
	"net/http"
	"os/exec"
)

func handleP08(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := func(h string) string {
		return "ping -c 1 " + h
	}(host)
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
