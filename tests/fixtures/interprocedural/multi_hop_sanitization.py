import os
import shlex


def entry(host):
    forward(host)


def forward(x):
    sanitizing_sink(x)


def sanitizing_sink(target):
    safe = shlex.quote(target)
    os.system(f"ping -c 1 {safe}")
