package vuln_variant_3

import (
	"fmt"
	"os/exec"
)

func PingHost(host string) ([]byte, error) {
	// GOLD: CWE-078
	return exec.Command("sh", "-c", fmt.Sprintf("ping -c 1 %s", host)).CombinedOutput()
}
