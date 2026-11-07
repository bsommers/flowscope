import os


def save_upload(upload_dir, filename, content):
    with open(os.path.join(upload_dir, filename), "wb") as f:
        f.write(content)
