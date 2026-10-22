def save_upload(upload_dir, filename, content):
    _write_to_disk(upload_dir, filename, content)


def _write_to_disk(upload_dir, filename, content):
    # GOLD: CWE-434
    with open(upload_dir + "/" + filename, "wb") as f:
        f.write(content)
