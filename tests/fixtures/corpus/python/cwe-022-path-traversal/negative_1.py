import os


def read_user_file(base_dir, user_filename):
    base = os.path.realpath(base_dir)
    full = os.path.realpath(os.path.join(base, user_filename))
    if not full.startswith(base + os.sep):
        raise PermissionError("path traversal attempt blocked")
    with open(full) as f:
        return f.read()
