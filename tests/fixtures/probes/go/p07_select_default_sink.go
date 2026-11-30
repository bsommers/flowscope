// probe: select-default-sink
package probes

import (
	"net/http"
	"os/exec"
)

func handleP07(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	done := make(chan struct{})
	select {
	case <-done:
	default:
		exec.Command("sh", "-c", "ping -c 1 "+host).Run()
	}
	w.WriteHeader(http.StatusOK)
}
