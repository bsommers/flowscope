import os
from utils import sanitize


def entry(host):
    safe = sanitize(host)
    os.system(f"ping -c 1 {safe}")
