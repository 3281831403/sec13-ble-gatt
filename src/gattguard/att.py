"""BLE ATT sessions: PDUs, MTU, permissions, delivery and the store digest.

A session owns an MTU, a handle table and a subscription set.  A PDU names an
operation, a handle and, for the writing operations, a value; a prepared write
also names an offset.  Handles run from one to six five five three five, values
never exceed five hundred twelve bytes and a single write must fit the MTU
minus three bytes.  Permissions are four: read only, write only, read and write,
and encrypted read and write.  Reading needs read only, read and write or the
encrypted level; writing needs write only, read and write or the encrypted
level; a notification needs the encrypted level and a subscription on that very
handle.  A write splices its value into the stored one at the given offset and
must stay inside the value bound, so a prepared write can assemble a long value
in pieces.  A batch is applied as a whole: one refused PDU returns the handle
table exactly as it arrived.  The walk is pdu, mtu, permission, delivery and
report, and the store digest folds every handle and its value in handle order.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid att pdu"
STAGES = ("pdu", "mtu", "permission", "delivery", "report")
KINDS = ("read", "write", "notify", "prepare")
FIELDS = {
    "read": {"op", "handle"},
    "notify": {"op", "handle"},
    "write": {"op", "handle", "value"},
    "prepare": {"op", "handle", "value", "offset"},
}
PERM_READ = 0
PERM_WRITE = 1
PERM_RW = 2
PERM_SECURE = 3
MIN_MTU = 23
MAX_MTU = 517
MAX_VALUE = 512
MAX_FRAMES = 16
MAX_HANDLE = 0xFFFF
HEX_CHARS = "0123456789abcdef"
DEFAULT_HANDLES = {5: {"perm": PERM_RW, "value": "0102"}}


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, low, high):
    if not isinstance(value, str) or not low <= len(value) <= high:
        raise ValueError(ERROR)
    if len(value) % 2 or any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the operations, the permissions and the stage list."""
    return {
        "kinds": list(KINDS),
        "permissions": {"read_only": PERM_READ, "write_only": PERM_WRITE,
                        "read_write": PERM_RW, "secure": PERM_SECURE},
        "min_mtu": MIN_MTU,
        "max_value": MAX_VALUE,
        "max_frames": MAX_FRAMES,
        "stages": list(STAGES),
    }


def parse_pdu(document):
    """Check one operation, its handle and its value."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    kind = document.get("op")
    if not isinstance(kind, str) or kind not in FIELDS:
        raise ValueError(ERROR)
    if set(document) != FIELDS[kind]:
        raise ValueError(ERROR)
    handle = _int(document["handle"], 1, MAX_HANDLE)
    pdu = {"op": kind, "handle": handle}
    if "value" in FIELDS[kind]:
        pdu["value"] = _hex(document["value"], 2, 2 * MAX_VALUE)
    if "offset" in FIELDS[kind]:
        pdu["offset"] = _int(document["offset"], 0, MAX_VALUE)
    return pdu


def open_session(mtu=MIN_MTU, handles=None, notify=()):
    """Build the session that owns the handle table."""
    mtu = _int(mtu, MIN_MTU, MAX_MTU)
    table = {}
    for handle, entry in (handles if handles is not None else DEFAULT_HANDLES).items():
        handle = _int(handle, 1, MAX_HANDLE)
        if not isinstance(entry, dict) or set(entry) != {"perm", "value"}:
            raise ValueError(ERROR)
        table[handle] = {"perm": _int(entry["perm"], 0, 3), "value": _hex(entry["value"], 0, 2 * MAX_VALUE)}
    try:
        subscriptions = set(notify)
    except TypeError:
        raise ValueError(ERROR) from None
    for handle in subscriptions:
        _int(handle, 1, MAX_HANDLE)
    return {"state": "ready", "mtu": mtu, "handles": table, "notify": subscriptions}


def _kind(pdu):
    if not isinstance(pdu, dict):
        raise ValueError(ERROR)
    op = pdu.get("op")
    if not isinstance(op, str) or op not in KINDS:
        raise ValueError(ERROR)
    return op


def _ready(state):
    if not isinstance(state, dict) or state.get("state") != "ready":
        raise ValueError(ERROR)
    if not isinstance(state.get("handles"), dict) or not isinstance(state.get("notify"), (set, frozenset)):
        raise ValueError(ERROR)
    return state


def check_mtu(state, pdu):
    """A single write must fit the MTU minus three bytes."""
    _ready(state)
    _int(state.get("mtu"), MIN_MTU, MAX_MTU)
    op = _kind(pdu)
    length = 0
    if op in ("write", "prepare"):
        if not isinstance(pdu.get("value"), str):
            raise ValueError(ERROR)
        length = len(pdu["value"]) // 2
    if op == "write":
        if length > state["mtu"] - 3:
            raise ValueError(ERROR)
    elif op == "prepare":
        offset = pdu.get("offset")
        if not isinstance(offset, int) or isinstance(offset, bool):
            raise ValueError(ERROR)
        if offset + length > MAX_VALUE:
            raise ValueError(ERROR)
    return state


def authorize(state, pdu):
    """Map the permission level and the subscription onto the operation."""
    _ready(state)
    op = _kind(pdu)
    entry = state["handles"].get(pdu.get("handle"))
    if entry is None:
        raise ValueError(ERROR)
    perm = entry["perm"]
    if op == "read":
        if perm not in (PERM_READ, PERM_RW, PERM_SECURE):
            raise ValueError(ERROR)
    elif op in ("write", "prepare"):
        if perm not in (PERM_WRITE, PERM_RW, PERM_SECURE):
            raise ValueError(ERROR)
    else:
        if perm not in (PERM_SECURE,):
            raise ValueError(ERROR)
        if pdu["handle"] not in state["notify"]:
            raise ValueError(ERROR)
    return state


def deliver(state, pdu):
    """Splice a written value into the handle at the given offset."""
    _ready(state)
    op = _kind(pdu)
    table = {handle: dict(entry) for handle, entry in state["handles"].items()}
    out = {"state": "ready", "mtu": state["mtu"], "handles": table, "notify": set(state["notify"])}
    if op in ("write", "prepare"):
        entry = table.get(pdu.get("handle"))
        if entry is None:
            raise ValueError(ERROR)
        fresh = _hex(pdu.get("value"), 2, 2 * MAX_VALUE)
        offset = pdu.get("offset", 0)
        if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
            raise ValueError(ERROR)
        old = entry["value"]
        if offset > len(old) // 2:
            raise ValueError(ERROR)
        head = old[: 2 * offset]
        tail = old[2 * (offset + len(fresh) // 2):]
        spliced = head + fresh + tail
        if len(spliced) // 2 > MAX_VALUE:
            raise ValueError(ERROR)
        entry["value"] = spliced
    return out


def subscribe(state, handle, on=True):
    """Add or drop a notification subscription."""
    _ready(state)
    handle = _int(handle, 1, MAX_HANDLE)
    if handle not in state["handles"] or not isinstance(on, bool):
        raise ValueError(ERROR)
    out = {"state": "ready", "mtu": state["mtu"],
           "handles": {key: dict(value) for key, value in state["handles"].items()},
           "notify": set(state["notify"])}
    if on:
        out["notify"].add(handle)
    else:
        out["notify"].discard(handle)
    return out


def store_digest(state):
    """Fold every handle and its value into one value."""
    _ready(state)
    lines = ["%d=%s" % (handle, state["handles"][handle]["value"])
             for handle in sorted(state["handles"])]
    return hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()


def _refuse(stage, reason, state):
    table = {}
    notify = set()
    mtu = MIN_MTU
    if isinstance(state, dict):
        table = {key: dict(value) for key, value in state.get("handles", {}).items()}
        notify = set(state.get("notify", set()))
        mtu = state.get("mtu", MIN_MTU)
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "accepted": (),
        "handles": {key: dict(value) for key, value in table.items()},
        "out": {"state": "ready", "mtu": mtu, "handles": table, "notify": notify},
    }

def run_session(state, frames):
    """Walk pdu, mtu, permission and delivery for every frame."""
    _ready(state)
    if not isinstance(frames, (list, tuple)) or not 1 <= len(frames) <= MAX_FRAMES:
        raise ValueError(ERROR)
    work = state
    accepted = []
    for document in frames:
        try:
            pdu = parse_pdu(document)
        except ValueError:
            return _refuse("pdu", "malformed_pdu", state)
        try:
            check_mtu(work, pdu)
        except ValueError:
            return _refuse("mtu", "mtu_refused", state)
        try:
            authorize(work, pdu)
        except ValueError:
            return _refuse("permission", "permission_refused", state)
        try:
            work = deliver(work, pdu)
        except ValueError:
            return _refuse("delivery", "delivery_refused", state)
        accepted.append("%s:%d" % (pdu["op"], pdu["handle"]))
    return {
        "state": "delivered",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "accepted": tuple(accepted),
        "handles": {handle: dict(entry) for handle, entry in work["handles"].items()},
        "out": work,
    }