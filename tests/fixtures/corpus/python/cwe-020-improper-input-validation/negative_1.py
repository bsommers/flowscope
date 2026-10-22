MAX_BUFFER_SIZE = 1 << 20


def allocate_buffer(requested_size):
    if requested_size < 0 or requested_size > MAX_BUFFER_SIZE:
        raise ValueError("requested_size out of bounds")
    return [0] * requested_size
