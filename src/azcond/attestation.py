"""Conditional access: conditions, grant controls and policy combining.

A claim blob is eleven bytes: the user name (8 ascii), a condition mask (1), a
risk level (1) and a tenant code (1).  Only the low three condition bits exist,
naming a compliant device, a trusted location and a modern client.

Each policy has trigger conditions and one grant.  Grants are ordered from the
weakest to the strongest: allow, mfa, compliant, compliant_mfa, block.  When
several policies trigger, the strongest grant wins whatever order the policies
came in, and a single block decides the outcome.  Evaluation walks parse,
tenant, match, grant, combine and settle; a refusal stops at its stage, trims
the stage list and reports neither a grant nor a list of triggered policies.
"""

from __future__ import annotations

ERROR = "invalid conditional claim"

GRANTS = ("allow", "mfa", "compliant", "compliant_mfa", "block")
POLICIES = {
    "p-base": {
        "conditions": {"compliant": True, "trusted": False, "modern": True, "max_risk": 2},
        "grant": "mfa",
    },
    "p-admin": {
        "conditions": {"compliant": False, "trusted": False, "modern": True, "max_risk": 1},
        "grant": "compliant_mfa",
    },
    "p-legacy": {
        "conditions": {"compliant": False, "trusted": True, "modern": False, "max_risk": 3},
        "grant": "block",
    },
    "p-open": {
        "conditions": {"compliant": False, "trusted": False, "modern": False, "max_risk": 0},
        "grant": "allow",
    },
}
EXCLUSIONS = {"p-admin": ("svc-bkup",)}
TENANTS = {"tenant-a": {"risk_cap": 2}, "tenant-b": {"risk_cap": 3}}
DEFAULT_TENANT = "tenant-a"
TENANT_CODES = {"tenant-a": 1, "tenant-b": 2}
TENANT_NAMES = {1: "tenant-a", 2: "tenant-b"}
STAGES = ("parse", "tenant", "match", "grant", "combine", "settle")
MAX_RISK = 3
MASK_LIMIT = 0x07
BLOB_LEN = 11


def _pad(text, width):
    if len(text) < 1 or len(text) > width or b"\x00" in text:
        raise ValueError(ERROR)
    return text.ljust(width, b"\x00")


def _unpad(field):
    text = field.rstrip(b"\x00")
    if not text:
        raise ValueError(ERROR)
    try:
        return text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc


def _fail(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["grant"] = None
    result["applied"] = []
    return result


def tenants(name=None):
    """Report one tenant risk cap, or the whole table when none is named."""
    if name is None:
        return {key: dict(value) for key, value in TENANTS.items()}
    if name not in TENANTS:
        raise ValueError(ERROR)
    return dict(TENANTS[name], tenant=name)


def grants():
    """Return the grant names from the weakest to the strongest."""
    return tuple(GRANTS)


def encode_claim(claim):
    """Write the eleven byte claim blob."""
    try:
        user_bytes = str(claim["user"]).encode("ascii")
    except (KeyError, TypeError, UnicodeEncodeError) as exc:
        raise ValueError(ERROR) from exc
    body = _pad(user_bytes, 8)
    flags = int(claim["flags"])
    risk = int(claim["risk"])
    tenant = str(claim["tenant"])
    if flags & ~MASK_LIMIT or not 0 <= risk <= MAX_RISK:
        raise ValueError(ERROR)
    if tenant not in TENANT_CODES:
        raise ValueError(ERROR)
    return body + bytes([flags, risk, TENANT_CODES[tenant]])


def decode_claim(blob):
    """Read the eleven byte claim blob, refusing bits and risks out of range."""
    try:
        data = bytes(blob)
    except (TypeError, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if len(data) != BLOB_LEN:
        raise ValueError(ERROR)
    flags = data[8]
    risk = data[9]
    tenant = TENANT_NAMES.get(data[10])
    if flags & ~MASK_LIMIT or not 0 <= risk <= MAX_RISK or tenant is None:
        raise ValueError(ERROR)
    return {
        "user": _unpad(data[0:8]),
        "flags": flags,
        "risk": risk,
        "tenant": tenant,
    }


def matches(claim, name):
    """Say whether one policy's conditions are met by the claim."""
    if name not in POLICIES:
        raise ValueError(ERROR)
    conditions = POLICIES[name]["conditions"]
    flags = int(claim["flags"])
    risk = int(claim["risk"])
    if conditions["compliant"] and not flags & 0x01:
        return False
    if conditions["trusted"] and not flags & 0x02:
        return False
    if conditions["modern"] and not flags & 0x04:
        return False
    return risk <= conditions["max_risk"]


def strongest(names):
    """Pick the strongest grant from a list of grant names."""
    if not names:
        return "allow"
    for name in names:
        if name not in GRANTS:
            raise ValueError(ERROR)
    return max(names, key=GRANTS.index)


def evaluate(claim, policy_names=None):
    """Run the whole gate over one claim and a set of policies."""
    names = list(POLICIES) if policy_names is None else list(policy_names)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "grant": "allow",
        "applied": [],
    }
    try:
        user = str(claim["user"])
        flags = int(claim["flags"])
        risk = int(claim["risk"])
        tenant = str(claim["tenant"])
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_claim")
    if not 1 <= len(user) <= 8 or flags & ~MASK_LIMIT:
        return _fail(result, "parse", "malformed_claim")
    if not 0 <= risk <= MAX_RISK or tenant not in TENANTS:
        return _fail(result, "parse", "malformed_claim")
    if any(not isinstance(name, str) or name not in POLICIES for name in names):
        return _fail(result, "parse", "malformed_claim")
    entry = TENANTS[tenant]
    if risk > entry["risk_cap"]:
        return _fail(result, "tenant", "risk_cap_exceeded")
    applied = [
        name
        for name in names
        if matches(claim, name) and user not in EXCLUSIONS.get(name, ())
    ]
    grants_found = [POLICIES[name]["grant"] for name in applied]
    outcome = strongest(grants_found)
    result["state"] = outcome
    result["stage"] = "settle"
    result["stages"] = list(STAGES)
    result["grant"] = outcome
    result["applied"] = applied
    return result