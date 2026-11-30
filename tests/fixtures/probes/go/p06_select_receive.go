// probe: select-receive
package probes

import (
	"net/http"
	"os/exec"
)

func handleP06(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	ch := make(chan string, 1)
	ch <- host
	var cmd string
	select {
	case h := <-ch:
		cmd = "ping -c 1 " + h
	}
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
