import os


def entry(host):
    run(host)
    run("localhost")


def run(target):
    os.system(f"ping -c 1 {target}")
