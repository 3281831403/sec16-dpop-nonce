"""Public acceptance tests for the DPoP nonce service."""

from __future__ import annotations

import hashlib

import pytest

from dpopnonce import (
    STAGES,
    admit_nonce,
    bind_key,
    compile_policy,
    grant,
    issue_nonce,
    profile,
    rotate,
    run_flow,
    verify_proof,
)

AUD = "https://as.example"
JTI = "jti-abcdefgh"
X256 = "a" * 43
Y256 = "b" * 43
JKT = hashlib.sha256("\n".join(["ES256", "P-256", X256, Y256]).encode("ascii")).hexdigest()[:32]


def doc(**over):
    raw = {
        "client_id": "client-a",
        "algs": ["ES256"],
        "scopes": ["read:orders", "write:orders"],
        "ttl": 120,
        "epoch": 2,
        "require_nonce": False,
    }
    raw.update(over)
    return {"nonce": raw}


def proof(**over):
    header = {"alg": "ES256", "typ": "dpop+jwt", "jwk": {"kty": "EC", "crv": "P-256", "x": X256, "y": Y256}}
    payload = {"htm": "POST", "htu": AUD + "/token", "iat": 1000, "jti": JTI}
    for key, value in over.items():
        if key == "alg":
            header["alg"] = value
        elif key == "crv":
            header["jwk"]["crv"] = value
        else:
            payload[key] = value
    return {"header": header, "payload": payload}


def parsed(**over):
    return compile_policy(doc(**over))


def proved(now=1000, history=None, **over):
    return verify_proof(parsed(), proof(**over), history or [], now)


def token(**over):
    raw = {"cnf": {"jkt": JKT}, "scope": ["write:orders", "read:orders"]}
    raw.update(over)
    return raw


def minted(store, now=1000, **over):
    return issue_nonce(proved(now=now, **over), store, now)


def test_nonce_expiry_edge_is_inclusive():
    store = {}
    ticket = minted(store)
    assert admit_nonce(ticket, store, ticket["nonce"], 1120)["state"] == "admitted"

    other = {}
    ticket = minted(other)
    assert admit_nonce(ticket, other, ticket["nonce"], 1121)["reason"] == "expired"


def test_proof_identifier_replay_scan():
    head = proved(history=[JTI, "otherjti12"])
    assert head["state"] == "skipped" and head["reason"] == "replay"


def test_confirmation_object_is_case_sensitive():
    store = {}
    ticket = minted(store)
    admitted = admit_nonce(ticket, store, ticket["nonce"], 1000)
    upper = bind_key(admitted, token(cnf={"jkt": JKT.upper()}))
    assert upper["state"] == "skipped" and upper["reason"] == "thumbprint"


def test_grant_never_leaves_the_policy():
    store = {}
    ticket = minted(store)
    admitted = admit_nonce(ticket, store, ticket["nonce"], 1000)
    stolen = bind_key(admitted, token(scope=["admin:orders"]))
    assert grant(stolen, ["admin:orders"])["reason"] == "scope"


def test_token_response_shape():
    store = {}
    ticket = minted(store)
    admitted = admit_nonce(ticket, store, ticket["nonce"], 1000)
    bound = bind_key(admitted, token())
    issued = grant(bound, ["read:orders", "write:orders"])
    assert issued["state"] == "issued" and issued["stages"] == list(STAGES)
    assert issued["token_type"] == "DPoP" and issued["expires_at"] == 1120
    assert set(issued) == {
        "state",
        "stage",
        "stages",
        "access_token",
        "token_type",
        "scope",
        "expires_at",
        "jkt",
    }