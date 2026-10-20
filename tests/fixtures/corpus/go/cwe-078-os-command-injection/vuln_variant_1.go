package vuln_variant_1

import "os/exec"

func PingHost(host string) ([]byte, error) {
	// GOLD: CWE-078
	return exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
}
