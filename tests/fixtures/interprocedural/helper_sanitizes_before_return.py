import os
import shlex


def entry(host):
    safe = sanitize(host)
    os.system(f"ping -c 1 {safe}")


def sanitize(value):
    return shlex.quote(value)
