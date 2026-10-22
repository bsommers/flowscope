# GOLD: CWE-798
DB_PASSWORD = "hunter2_placeholder_password"


def connect(driver, db_user):
    return driver.connect(user=db_user, password=DB_PASSWORD)
