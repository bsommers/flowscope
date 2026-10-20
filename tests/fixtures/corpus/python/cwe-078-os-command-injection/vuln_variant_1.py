import os


def ping_host(host):
    # GOLD: CWE-078
    os.system("ping -c 1 " + host)
