import os

ALLOWED_EXTENSIONS = (".png", ".jpg", ".jpeg", ".pdf")


def save_upload(upload_dir, filename, content):
    if not filename.lower().endswith(ALLOWED_EXTENSIONS):
        raise ValueError("file type not allowed")
    with open(os.path.join(upload_dir, filename), "wb") as f:
        f.write(content)
