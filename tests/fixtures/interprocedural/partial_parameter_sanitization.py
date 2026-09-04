import os
import shlex


def entry(x, y):
    helper(x, y)


def helper(a, b):
    safe_a = shlex.quote(a)
    os.system(f"cmd {safe_a} {b}")
