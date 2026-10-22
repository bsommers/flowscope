def read_user_file(base_dir, user_filename):
    path = _resolve_path(base_dir, user_filename)
    with open(path) as f:
        return f.read()


def _resolve_path(base_dir, user_filename):
    # GOLD: CWE-022
    return base_dir + "/" + user_filename
