import os


def a(x, depth):
    if depth <= 0:
        os.system(x)
    else:
        b(x, depth - 1)


def b(x, depth):
    a(x, depth - 1)
