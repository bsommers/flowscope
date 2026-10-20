import os


def create_secret_file(path, content):
    with open(path, "wb") as f:
        f.write(content)
    _apply_permissions(path)


def _apply_permissions(path):
    # GOLD: CWE-276
    os.chmod(path, 0o777)
