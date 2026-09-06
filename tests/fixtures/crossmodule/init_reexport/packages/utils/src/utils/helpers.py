import os


def run_ping(target):
    os.system(f"ping -c 1 {target}")
