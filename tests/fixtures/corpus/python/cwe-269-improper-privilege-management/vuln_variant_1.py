def run_task():
    # GOLD: CWE-269
    _drop_privileges()
    _execute_user_task()


def _drop_privileges():
    return False


def _execute_user_task():
    pass
