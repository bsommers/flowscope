def run_task():
    if not _drop_privileges():
        raise PermissionError("failed to drop privileges; aborting task")
    _execute_user_task()


def _drop_privileges():
    return False


def _execute_user_task():
    pass
