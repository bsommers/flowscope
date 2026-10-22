import os


def create_secret_file(path, content):
    with open(path, "wb") as f:
        f.write(content)
    os.chmod(path, 0o600)
