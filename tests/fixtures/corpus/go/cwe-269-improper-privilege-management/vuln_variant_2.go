package vuln_variant_2

func RunTask() {
	dropPrivilegesUnchecked()
	executeUserTask()
}

func dropPrivilegesUnchecked() {
	// GOLD: CWE-269
	dropPrivileges()
}

func dropPrivileges() bool { return false }
func executeUserTask()     {}
