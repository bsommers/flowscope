def allocate_buffer(requested_size):
    return _new_buffer(requested_size)


def _new_buffer(size):
    # GOLD: CWE-020
    return [0] * size
