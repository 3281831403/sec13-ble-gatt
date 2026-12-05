"""Public checks for the BLE ATT session walk."""

from __future__ import annotations

import hashlib

import pytest

from gattguard import (
    STAGES,
    authorize,
    check_mtu,
    deliver,
    open_session,
    parse_pdu,
    profile,
    run_session,
    store_digest,
    subscribe,
)

READ = 0
WRITE = 1
RW = 2
SECURE = 3


def table():
    return {
        5: {"perm": RW, "value": "01020304"},
        7: {"perm": SECURE, "value": "aabb"},
        9: {"perm": READ, "value": "cc"},
        11: {"perm": WRITE, "value": "dd"},
    }


def session(mtu=23, notify=(), handles=None):
    return open_session(mtu, table() if handles is None else handles, notify)


def test_pdu_fields_and_limits():
    front = profile()
    assert front["kinds"] == ["read", "write", "notify", "prepare"]
    assert front["permissions"]["secure"] == SECURE
    assert front["max_value"] == 512 and front["stages"] == list(STAGES)

    assert parse_pdu({"op": "read", "handle": 5}) == {"op": "read", "handle": 5}
    assert parse_pdu({"op": "write", "handle": 5, "value": "0102"})["value"] == "0102"
    prepared = parse_pdu({"op": "prepare", "handle": 5, "value": "01", "offset": 4})
    assert prepared == {"op": "prepare", "handle": 5, "value": "01", "offset": 4}

    for bad in (
        {"op": "indicate", "handle": 5},
        {"op": "read", "handle": 0},
        {"op": "read", "handle": 65536},
        {"op": "read"},
        {"op": "read", "handle": 5, "value": "00"},
        {"op": "write", "handle": 5},
        {"op": "write", "handle": 5, "value": "0"},
        {"op": "write", "handle": 5, "value": "00" * 513},
        {"op": "prepare", "handle": 5, "value": "00"},
        {"op": "prepare", "handle": 5, "value": "00", "offset": -1},
        {"op": "notify", "handle": 5, "offset": 0},
    ):
        with pytest.raises(ValueError):
            parse_pdu(bad)


def test_session_table_and_mtu():
    state = session(mtu=23)
    assert state["state"] == "ready" and state["mtu"] == 23
    assert state["handles"][5] == {"perm": RW, "value": "01020304"}
    assert state["notify"] == set()

    with pytest.raises(ValueError):
        open_session(22)
    with pytest.raises(ValueError):
        open_session(518)
    with pytest.raises(ValueError):
        open_session(23, {0: {"perm": RW, "value": "00"}})
    with pytest.raises(ValueError):
        open_session(23, {5: {"perm": 4, "value": "00"}})
    with pytest.raises(ValueError):
        open_session(23, {5: {"perm": RW, "value": "0"}})

    fit = {"op": "write", "handle": 5, "value": "00" * 20}
    assert check_mtu(state, fit)["mtu"] == 23
    with pytest.raises(ValueError):
        check_mtu(state, {"op": "write", "handle": 5, "value": "00" * 21})
    long_write = {"op": "prepare", "handle": 5, "value": "00" * 200, "offset": 0}
    assert check_mtu(state, long_write)["mtu"] == 23
    with pytest.raises(ValueError):
        check_mtu(state, {"op": "prepare", "handle": 5, "value": "00" * 200, "offset": 400})
    with pytest.raises(ValueError):
        check_mtu({"state": "other"}, fit)


def test_permissions_matrix():
    state = session()
    assert authorize(state, {"op": "read", "handle": 5})["state"] == "ready"
    assert authorize(state, {"op": "read", "handle": 9})["state"] == "ready"
    for handle in (11,):
        with pytest.raises(ValueError):
            authorize(state, {"op": "read", "handle": handle})
    assert authorize(state, {"op": "write", "handle": 5, "value": "00"})["state"] == "ready"
    assert authorize(state, {"op": "write", "handle": 11, "value": "00"})["state"] == "ready"
    for handle in (9,):
        with pytest.raises(ValueError):
            authorize(state, {"op": "write", "handle": handle, "value": "00"})
    for handle in (9, 11, 5):
        with pytest.raises(ValueError):
            authorize(state, {"op": "notify", "handle": handle})
    with pytest.raises(ValueError):
        authorize(state, {"op": "read", "handle": 6})

    subscribed = subscribe(state, 7)
    assert subscribed["notify"] == {7}
    assert authorize(subscribed, {"op": "notify", "handle": 7})["state"] == "ready"
    assert subscribe(subscribed, 7, False)["notify"] == set()
    with pytest.raises(ValueError):
        subscribe(state, 6)
    with pytest.raises(ValueError):
        subscribe(state, 5, "yes")


def test_delivery_splices_at_offset():
    state = session()
    written = deliver(state, {"op": "write", "handle": 5, "value": "ffff", "offset": 1})
    assert written["handles"][5]["value"] == "01ffff04"
    appended = deliver(state, {"op": "prepare", "handle": 5, "value": "eeff", "offset": 4})
    assert appended["handles"][5]["value"] == "01020304eeff"
    assert state["handles"][5]["value"] == "01020304"
    empty = deliver(state, {"op": "write", "handle": 9, "value": "00", "offset": 0})
    assert empty["handles"][9]["value"] == "00"

    with pytest.raises(ValueError):
        deliver(state, {"op": "prepare", "handle": 5, "value": "00" * 8, "offset": 512})
    notified = deliver(subscribe(state, 7), {"op": "notify", "handle": 7})
    assert notified["handles"] == state["handles"]


def test_batch_rollback_and_digest():
    state = session()
    frames = [
        {"op": "prepare", "handle": 5, "value": "aabb", "offset": 0},
        {"op": "read", "handle": 9},
        {"op": "notify", "handle": 7},
    ]
    blocked = run_session(state, frames)
    assert blocked["state"] == "rejected" and blocked["stage"] == "permission"
    assert blocked["stages"] == list(STAGES[:2]) and blocked["accepted"] == ()
    assert blocked["handles"] == state["handles"]
    assert blocked["out"]["handles"] == state["handles"]

    good = run_session(subscribe(state, 7), frames)
    assert good["state"] == "delivered" and good["stages"] == list(STAGES)
    assert good["accepted"] == ("prepare:5", "read:9", "notify:7")
    assert good["handles"][5]["value"] == "aabb0304"

    body = "5=aabb0304\n7=aabb\n9=cc\n11=dd"
    assert store_digest(good["out"]) == hashlib.sha256(body.encode("ascii")).hexdigest()
    with pytest.raises(ValueError):
        store_digest({"state": "other"})
    with pytest.raises(ValueError):
        run_session(state, [])