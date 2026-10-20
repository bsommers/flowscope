import subprocess


def ping_host(host):
    # GOLD: CWE-078
    subprocess.run(f"ping -c 1 {host}", shell=True)
