def allocate_buffer(requested_size):
    # GOLD: CWE-020
    return [0] * requested_size
