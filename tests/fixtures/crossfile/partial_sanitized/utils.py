import os
import shlex


def helper(a, b):
    safe_a = shlex.quote(a)
    os.system(f"cmd {safe_a} {b}")
