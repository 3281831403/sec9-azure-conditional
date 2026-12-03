"""Public smoke tests for conditional access."""

from __future__ import annotations

import pytest

from azcond import (
    STAGES,
    decode_claim,
    encode_claim,
    evaluate,
    grants,
    matches,
    strongest,
    tenants,
)

BASE = {"user": "alice", "flags": 0b101, "risk": 1, "tenant": "tenant-a"}


def test_tenant_table_and_grant_order() -> None:
    table = tenants()
    assert table["tenant-a"]["risk_cap"] == 2
    assert table["tenant-b"]["risk_cap"] == 3
    assert tenants("tenant-b")["risk_cap"] == 3
    assert tenants("tenant-a")["tenant"] == "tenant-a"
    with pytest.raises(ValueError):
        tenants("tenant-c")
    assert grants() == ("allow", "mfa", "compliant", "compliant_mfa", "block")
    assert strongest(["allow", "mfa"]) == "mfa"
    assert strongest(["compliant", "mfa"]) == "compliant"
    assert strongest(["mfa", "block", "allow"]) == "block"
    assert strongest([]) == "allow"
    with pytest.raises(ValueError):
        strongest(["unknown"])


def test_claim_blob_is_fixed_length_and_bounded() -> None:
    blob = encode_claim(BASE)
    assert len(blob) == 11
    assert decode_claim(blob) == BASE
    assert encode_claim(decode_claim(blob)) == blob
    with pytest.raises(ValueError):
        encode_claim(dict(BASE, flags=0x08))
    with pytest.raises(ValueError):
        encode_claim(dict(BASE, risk=4))
    with pytest.raises(ValueError):
        decode_claim(blob[:8] + b"\x08" + blob[9:])
    with pytest.raises(ValueError):
        decode_claim(blob[:9] + b"\x04" + blob[10:])
    with pytest.raises(ValueError):
        decode_claim(blob[:10] + b"\x03")
    with pytest.raises(ValueError):
        decode_claim(blob[:-1])


def test_policy_conditions_cover_bits_and_risk() -> None:
    assert matches(BASE, "p-base") is True
    assert matches(BASE, "p-admin") is True
    assert matches(BASE, "p-legacy") is False
    assert matches({"flags": 0b010, "risk": 3}, "p-legacy") is True
    assert matches({"flags": 0b010, "risk": 3}, "p-base") is False
    assert matches({"flags": 0b111, "risk": 1}, "p-open") is False
    assert matches({"flags": 0b000, "risk": 0}, "p-open") is True
    with pytest.raises(ValueError):
        matches(BASE, "p-missing")


def test_the_strongest_grant_wins_in_any_order() -> None:
    outcome = evaluate(BASE)
    assert outcome["state"] == "compliant_mfa"
    assert outcome["grant"] == "compliant_mfa"
    assert outcome["stages"] == list(STAGES)
    assert outcome["applied"] == ["p-base", "p-admin"]
    assert evaluate(BASE, ["p-admin", "p-base"])["grant"] == "compliant_mfa"
    assert evaluate(BASE, ["p-base"])["grant"] == "mfa"
    assert evaluate(BASE, ["p-admin"])["grant"] == "compliant_mfa"
    trusted = {"user": "alice", "flags": 0b010, "risk": 1, "tenant": "tenant-a"}
    blocked = evaluate(trusted)
    assert blocked["grant"] == "block"
    assert blocked["state"] == "block"
    assert evaluate(trusted, ["p-legacy", "p-open"])["grant"] == "block"


def test_exclusions_and_tenant_caps_run_before_grants() -> None:
    backup = dict(BASE, user="svc-bkup")
    assert evaluate(backup)["applied"] == ["p-base"]
    assert evaluate(backup)["grant"] == "mfa"
    edge = {"user": "alice", "flags": 0b010, "risk": 3, "tenant": "tenant-b"}
    assert evaluate(edge)["grant"] == "block"
    over = dict(BASE, risk=3)
    refused = evaluate(over)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "tenant"
    assert refused["reason"] == "risk_cap_exceeded"
    assert refused["stages"] == ["parse", "tenant"]
    assert refused["grant"] is None
    assert refused["applied"] == []