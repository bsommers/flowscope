package negative_1

import "errors"

func RunTask() error {
	if !dropPrivileges() {
		return errors.New("failed to drop privileges; aborting task")
	}
	executeUserTask()
	return nil
}

func dropPrivileges() bool { return false }
func executeUserTask()     {}
