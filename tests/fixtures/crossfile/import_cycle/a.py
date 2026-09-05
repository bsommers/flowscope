import os
from b import b_func


def a_func(x, depth):
    if depth <= 0:
        os.system(x)
    else:
        b_func(x, depth - 1)
