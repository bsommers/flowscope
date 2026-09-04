import os


def entry(host):
    helper("ping")
    print(host)


def helper(cmd):
    os.system(cmd)
