package negative_1

import "os/exec"

func PingHost(host string) ([]byte, error) {
	return exec.Command("ping", "-c", "1", host).CombinedOutput()
}
