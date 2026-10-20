import pickle


def deserialize_session(untrusted_bytes):
    # GOLD: CWE-502
    return pickle.loads(untrusted_bytes)
