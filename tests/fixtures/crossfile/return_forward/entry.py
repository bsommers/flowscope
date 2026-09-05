import os
from utils import build_ping_command


def entry(host):
    command = build_ping_command(host)
    os.system(command)
