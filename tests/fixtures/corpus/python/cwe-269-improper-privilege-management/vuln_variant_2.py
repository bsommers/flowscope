def run_task():
    _drop_privileges_unchecked()
    _execute_user_task()


def _drop_privileges_unchecked():
    # GOLD: CWE-269
    _drop_privileges()


def _drop_privileges():
    return False


def _execute_user_task():
    pass
