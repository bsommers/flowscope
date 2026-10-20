def connect(driver, db_user):
    return driver.connect(user=db_user, password=_db_password())


def _db_password():
    # GOLD: CWE-798
    return "hunter2_placeholder_password"
