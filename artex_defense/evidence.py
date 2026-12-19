"""Evidence bundle signing and verification.

Chapter: shared (used by Ch. 2, 11, 12). Threat: findings detached from the
traffic that supposedly proves them, or altered after export. Defence:
HMAC-SHA256 over canonical JSON of finding + witness hashes; verification
recomputes and compares in constant time. Bundles must be plain JSON
objects (string keys; string/number/boolean/null/list/object values):
without that, canonicalisation collides -- ``{1: "x"}`` and ``{"1": "x"}``
or a tuple and a list would share one signature. Limits: proves integrity
and possession of the key, not that the underlying observation was
truthful. There is no domain separation, so use a dedicated key for
evidence bundles, never the operator-steering key.
"""
import hashlib
import hmac
import json
import math


def _check_json_value(value, path="bundle", depth=0):
    if depth > 100:
        raise ValueError(f"{path} is nested too deeply to sign")
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} must be a finite number")
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check_json_value(item, f"{path}[{i}]", depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(
                    f"{path} keys must be strings, got {key!r}; "
                    "non-string keys collide in canonical JSON")
            _check_json_value(item, f"{path}.{key}", depth + 1)
        return
    raise ValueError(
        f"{path} must be JSON data (str, number, bool, null, list or "
        f"object), got {type(value).__name__}; convert tuples/sets/bytes "
        "explicitly so the signed form is unambiguous")


def _canonical(bundle):
    if not isinstance(bundle, dict):
        raise ValueError(
            f"bundle must be a dict, got {type(bundle).__name__}")
    _check_json_value(bundle)
    return json.dumps(bundle, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode()


def _check_key(key):
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValueError(
            "a non-empty bytes signing key is required; a str password "
            "is not a key -- use 32+ random bytes from a vault")
    return bytes(key)


def sign_bundle(bundle, key: bytes) -> str:
    return hmac.new(_check_key(key), _canonical(bundle),
                    hashlib.sha256).hexdigest()


def verify_bundle(bundle, key: bytes, signature: str) -> bool:
    """True only for a well-formed signature over exactly this bundle.

    A malformed signature (wrong type, non-ASCII, wrong length) is a
    verification failure, never an exception.
    """
    if not isinstance(signature, str) or not signature.isascii():
        return False
    try:
        expected = sign_bundle(bundle, key)
    except ValueError:
        return False
    return hmac.compare_digest(expected, signature.strip().lower())


def witness_hash(request: bytes, response: bytes) -> str:
    for name, part in (("request", request), ("response", response)):
        if not isinstance(part, (bytes, bytearray)):
            raise TypeError(
                f"witness_hash {name} must be bytes, got "
                f"{type(part).__name__}; encode text first, e.g. "
                f"{name}.encode()")
    h = hashlib.sha256()
    h.update(len(request).to_bytes(8, "big"))
    h.update(request)
    h.update(len(response).to_bytes(8, "big"))
    h.update(response)
    return h.hexdigest()
