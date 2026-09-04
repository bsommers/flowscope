import os
import shlex


def run(host, mode):
    if mode == "safe":
        host = shlex.quote(host)
        os.system(host)
    else:
        os.system(host)
