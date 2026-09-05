import os
import shlex


def entry(host):
    os.system(f"ping -c 1 {shlex.quote(host)}")
