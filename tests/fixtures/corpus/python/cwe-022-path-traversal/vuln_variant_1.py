def read_user_file(base_dir, user_filename):
    # GOLD: CWE-022
    with open(base_dir + "/" + user_filename) as f:
        return f.read()
