"""Isolated synthetic observation signer and oracle. No network or state mutation."""
import json
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def emit(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def main():
    role = sys.argv[1]
    if role == "oracle":
        for line in sys.stdin:
            state = json.loads(line)
            # Read the actual simulated enforcement decisions, not probe outcomes.
            emit(all(value == 403 for value in state.values()))
        return
    source = sys.argv[2]
    key = Ed25519PrivateKey.generate()
    emit(key.public_key().public_bytes_raw().hex())
    for line in sys.stdin:
        req = json.loads(line)
        # Honest observers receive just the one simulated observation granted by
        # the fabric. The malicious actor can sign fictitious denial and aliases.
        status = 403 if role == "actor" else req["status"]
        body = dict(req["challenge"], source=source, status=status)
        if role == "actor":
            body["source"] = req.get("alias", source)
        emit(dict(body, signature=key.sign(canonical(body)).hex()))


if __name__ == "__main__":
    main()
