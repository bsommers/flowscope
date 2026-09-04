import os
import shlex


def run(host, other_host):
    safe = shlex.quote(host)
    safe = other_host
    os.system(safe)
