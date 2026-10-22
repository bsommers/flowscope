package vuln_variant_2

import "os/exec"

func PingHost(host string) ([]byte, error) {
	cmd := buildPingCommand(host)
	return exec.Command("sh", "-c", cmd).CombinedOutput()
}

func buildPingCommand(host string) string {
	// GOLD: CWE-078
	return "ping -c 1 " + host
}
