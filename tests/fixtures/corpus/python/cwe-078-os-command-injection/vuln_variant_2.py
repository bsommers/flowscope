import os


def ping_host(host):
    command = _build_ping_command(host)
    os.system(command)


def _build_ping_command(host):
    # GOLD: CWE-078
    return "ping -c 1 " + host
