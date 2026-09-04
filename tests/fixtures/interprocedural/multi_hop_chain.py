import os


def entry(host):
    forward(host)


def forward(x):
    run_sink(x)


def run_sink(target):
    os.system(f"ping -c 1 {target}")
