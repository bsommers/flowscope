import os
import shlex


def run_ping_safe(target):
    safe_target = shlex.quote(target)
    os.system(f"ping -c 1 {safe_target}")
