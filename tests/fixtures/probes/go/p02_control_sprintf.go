// probe: control-sprintf
package probes

import (
	"fmt"
	"net/http"
	"os/exec"
)

func handleP02(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := fmt.Sprintf("ping -c 1 %s", host)
	exec.Command("sh", "-c", cmd).Run()
	w.WriteHeader(http.StatusOK)
}
