import os
import shlex


def entry(host):
    run_ping_safe(host)


def run_ping_safe(target):
    safe_target = shlex.quote(target)
    os.system(f"ping -c 1 {safe_target}")
