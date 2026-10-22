import json


def deserialize_session(untrusted_bytes):
    return json.loads(untrusted_bytes)
