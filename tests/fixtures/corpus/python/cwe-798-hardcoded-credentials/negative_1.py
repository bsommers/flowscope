import os


def connect(driver, db_user):
    password = os.environ.get("DB_PASSWORD")
    if not password:
        raise RuntimeError("DB_PASSWORD environment variable not set")
    return driver.connect(user=db_user, password=password)
