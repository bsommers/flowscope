// probe: funclit-sink
package probes

import (
	"net/http"
	"os/exec"
)

func handleP10(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	run := func(c string) {
		exec.Command("sh", "-c", c).Run()
	}
	run("ping -c 1 " + host)
	w.WriteHeader(http.StatusOK)
}
