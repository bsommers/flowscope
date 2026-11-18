import os


def save_upload(upload_dir, filename):
    fd = os.open(upload_dir + "/" + filename, os.O_WRONLY | os.O_CREAT)
    os.close(fd)
