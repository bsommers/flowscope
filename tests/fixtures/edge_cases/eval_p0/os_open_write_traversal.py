import os
from flask import request


def save_upload():
    filename = request.args.get("name")
    fd = os.open("/srv/data/" + filename, os.O_WRONLY | os.O_CREAT)
    os.close(fd)
