"""DPoP nonce service for a token endpoint.

Stages advance in order: server policy parse, proof envelope, nonce mint,
epoch admission, key binding, scope grant.  A nonce is a single-use ticket:
it is minted in the current epoch, admitted once, and every later admission of
the same ticket must fail even if the ticket itself is still fresh.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid nonce flow"
STAGES = ("parse", "proof", "nonce", "epoch", "bind", "grant")
ALGS = ("ES256", "ES384")
CURVE = {"ES256": "P-256", "ES384": "P-384"}
WIDTH = {"P-256": 43, "P-384": 64}
AUDIENCE = "https://as.example"
NONCE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")
JTI = re.compile(r"^[A-Za-z0-9_-]{8,48}$")
SCOPE = re.compile(r"^[a-z][a-z0-9:._-]{2,31}$")
CONFIRM = re.compile(r"^[0-9a-fA-F]{32}$")
MIN_TTL = 30
MAX_TTL = 300
MAX_EPOCH = 64
MAX_PENDING = 32
PROOF_MAX = 60
PROOF_SKEW = 5
MAX_SCOPES = 4


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def profile():
    """Report the stage order and the numeric envelopes of the service."""
    return {
        "stages": list(STAGES),
        "algs": list(ALGS),
        "ttl": [MIN_TTL, MAX_TTL],
        "epoch": MAX_EPOCH,
        "pending": MAX_PENDING,
        "audience": AUDIENCE,
    }


def compile_policy(document):
    """Validate the nonce service policy document."""
    if not isinstance(document, dict) or set(document) != {"nonce"}:
        _fail()
    raw = _exact(
        document["nonce"],
        ("client_id", "algs", "scopes", "ttl", "epoch", "require_nonce"),
    )
    client = _text(raw["client_id"], 32)
    if not client.islower():
        _fail()
    algs = []
    for item in _items(raw["algs"], 1, 2):
        if item not in ALGS or item in algs:
            _fail()
        algs.append(item)
    scopes = []
    for item in _items(raw["scopes"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    ttl = _int(raw["ttl"], MIN_TTL, MAX_TTL)
    epoch = _int(raw["epoch"], 1, MAX_EPOCH)
    if not isinstance(raw["require_nonce"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "client_id": client,
        "algs": algs,
        "scopes": scopes,
        "ttl": ttl,
        "epoch": epoch,
        "require_nonce": raw["require_nonce"],
    }


def verify_proof(parsed, proof, history, now):
    """Check the proof envelope, its freshness and its identifier."""
    if parsed.get("state") != "parsed":
        return parsed
    envelope = _object(proof, ("header", "payload"))
    head = _exact(envelope["header"], ("alg", "typ", "jwk"))
    if head["alg"] not in parsed["algs"]:
        _fail()
    if head["typ"] != "dpop+jwt":
        _fail()
    jwk = _exact(head["jwk"], ("kty", "crv", "x", "y"))
    if jwk["kty"] != "EC" or jwk["crv"] != CURVE[head["alg"]]:
        _fail()
    width = WIDTH[jwk["crv"]]
    for name in ("x", "y"):
        if B64.match(_text(jwk[name], width, width)) is None:
            _fail()
    body = _exact(envelope["payload"], ("htm", "htu", "iat", "jti"))
    if body["htm"] != "POST":
        _fail()
    if body["htu"] != AUDIENCE + "/token":
        return _skip("proof", "endpoint")
    stamp = _int(now, 0, 10 ** 9)
    issued = _int(body["iat"], 0, 10 ** 9)
    if issued > stamp + PROOF_SKEW:
        return _skip("proof", "future")
    if issued < stamp - PROOF_MAX - 3600:
        return _skip("proof", "stale")
    jti = _text(body["jti"], 48, 8)
    if JTI.match(jti) is None:
        _fail()
    seen = []
    for item in _items(history, 0, 64):
        seen.append(_text(item, 48, 8))
    if seen and seen[-1] == jti:
        return _skip("proof", "replay")
    jkt = hashlib.sha256(
        "\n".join([head["alg"], jwk["crv"], jwk["x"], jwk["y"]]).encode("ascii")
    ).hexdigest()[:32]
    state = dict(parsed)
    state.update(
        {
            "state": "proved",
            "stage": "proof",
            "stages": list(STAGES[:2]),
            "now": stamp,
            "jkt": jkt,
            "jti": jti,
            "seen": seen,
        }
    )
    return state


def issue_nonce(proved, store, now):
    """Mint one single-use nonce bound to client, key and epoch."""
    if proved.get("state") != "proved":
        return proved
    if not isinstance(store, dict) or len(store) > MAX_PENDING:
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    material = "{}:{}:{}:{}".format(
        proved["client_id"], proved["jkt"], proved["epoch"], proved["jti"]
    )
    value = hashlib.sha256(material.encode("ascii")).hexdigest()[:32]
    digest = hashlib.sha256(
        "{}{}{}{}".format(proved["client_id"], proved["jkt"], proved["epoch"], value).encode("ascii")
    ).hexdigest()[:32]
    if len(store) >= MAX_PENDING:
        return _skip("nonce", "full")
    store[digest] = {
        "expires_at": stamp + proved["ttl"],
        "epoch": proved["epoch"],
        "used": False,
        "value": value,
    }
    state = dict(proved)
    state.update(
        {
            "state": "minted",
            "stage": "nonce",
            "stages": list(STAGES[:3]),
            "nonce": value,
            "digest": digest,
            "store": store,
        }
    )
    return state


def admit_nonce(minted, store, nonce, now):
    """Admit a nonce once, in the current epoch, before it expires."""
    if minted.get("state") != "minted":
        return minted
    if not isinstance(store, dict) or len(store) > MAX_PENDING:
        _fail()
    value = _text(nonce, 64)
    if NONCE.match(value) is None:
        _fail()
    digest = hashlib.sha256(
        "{}{}{}{}".format(minted["client_id"], minted["jkt"], minted["epoch"], value).encode("ascii")
    ).hexdigest()[:32]
    entry = store.get(digest)
    if entry is None:
        return _skip("epoch", "unknown")
    stamp = _int(now, 0, 10 ** 9)
    if entry["epoch"] > minted["epoch"]:
        return _skip("epoch", "epoch")
    entry["used"] = False
    if entry["used"]:
        return _skip("epoch", "reused")
    if stamp >= entry["expires_at"]:
        return _skip("epoch", "expired")
    entry["used"] = True
    state = dict(minted)
    state.update(
        {
            "state": "admitted",
            "stage": "epoch",
            "stages": list(STAGES[:4]),
            "now": stamp,
        }
    )
    return state


def bind_key(admitted, token):
    """Bind the token to the proof key with an exact confirmation object."""
    if admitted.get("state") != "admitted":
        return admitted
    claims = _object(token, ("cnf", "scope"))
    cnf = _object(claims["cnf"], ("jkt",), ("kid",))
    thumb = cnf["jkt"]
    if not isinstance(thumb, str) or CONFIRM.match(thumb) is None:
        _fail()
    if thumb.lower() != admitted["jkt"].lower():
        return _skip("bind", "thumbprint")
    scopes = []
    for item in _items(claims["scope"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    state = dict(admitted)
    state.update(
        {
            "state": "bound",
            "stage": "bind",
            "stages": list(STAGES[:5]),
            "granted": scopes,
        }
    )
    return state


def grant(bound, requested):
    """Grant the intersection in token order, never beyond the policy."""
    if bound.get("state") != "bound":
        return bound
    asked = []
    for item in _items(requested, 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in asked:
            _fail()
        asked.append(text)
    chosen = []
    for text in bound["granted"]:
        if text in asked:
            chosen.append(text)
    if not chosen:
        return _skip("grant", "scope")
    digest = hashlib.sha256(
        "{}:{}:{}".format(bound["jkt"], bound["now"], ",".join(chosen)).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "issued",
        "stage": "grant",
        "stages": list(STAGES),
        "access_token": "at_" + digest,
        "token_type": "DPoP",
        "scope": chosen,
        "expires_at": bound["now"] + bound["ttl"],
        "jkt": bound["jkt"],
        "client_id": bound["client_id"],
    }


def rotate(parsed, store):
    """Advance the epoch and drop tickets that belong to older epochs."""
    if parsed.get("state") != "parsed":
        return parsed
    if not isinstance(store, dict) or len(store) > MAX_PENDING:
        _fail()
    target = _int(parsed["epoch"] + 1, 1, MAX_EPOCH + 1)
    if target > MAX_EPOCH:
        return _skip("epoch", "limit")
    for key in [k for k, v in store.items() if v["epoch"] != target - 1]:
        del store[key]
    state = dict(parsed)
    state.update(
        {
            "state": "rotated",
            "stage": "epoch",
            "stages": list(STAGES[:4]),
            "epoch": target,
            "store": store,
        }
    )
    return state


def run_flow(document, proof, history, store, token, requested, now):
    """Drive parse, proof, nonce, epoch, bind and grant in order."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        proved = verify_proof(parsed, proof, history, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("proof", "malformed_proof")
    if proved["state"] != "proved":
        return proved
    try:
        minted = issue_nonce(proved, store, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("nonce", "malformed_nonce")
    if minted["state"] != "minted":
        return minted
    try:
        admitted = admit_nonce(minted, store, minted["nonce"], stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("epoch", "malformed_store")
    if admitted["state"] != "admitted":
        return admitted
    try:
        bound = bind_key(admitted, token)
    except (ValueError, TypeError, KeyError):
        return _rejected("bind", "malformed_token")
    if bound["state"] != "bound":
        return bound
    try:
        return grant(bound, requested)
    except (ValueError, TypeError, KeyError):
        return _rejected("grant", "malformed_request")