import os
import numpy


def isolated_entry(host):
    os.system(f"ping -c 1 {host}")
