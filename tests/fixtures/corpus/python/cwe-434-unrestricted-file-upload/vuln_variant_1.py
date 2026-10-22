def save_upload(upload_dir, filename, content):
    # GOLD: CWE-434
    with open(upload_dir + "/" + filename, "wb") as f:
        f.write(content)
