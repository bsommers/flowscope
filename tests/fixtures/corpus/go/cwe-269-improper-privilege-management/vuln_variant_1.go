package vuln_variant_1

func RunTask() {
	// GOLD: CWE-269
	dropPrivileges()
	executeUserTask()
}

func dropPrivileges() bool { return false }
func executeUserTask()     {}
