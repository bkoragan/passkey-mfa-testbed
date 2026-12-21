"""Relying-party token policy: enforce phishing-resistant authentication per tier.

The RP must *verify* the acr/amr it receives, not just request them with
acr_values, because an IdP may fall back to a weaker method or an attacker may
present a token from a weaker flow.

acr values follow OpenID Connect EAP ACR Values 1.0:
    phr  = phishing-resistant
    phrh = phishing-resistant, key held in hardware
amr values follow RFC 8176 ("hwk", "swk", "user", "pin", "otp", "sms", "pwd", ...)
plus "pop" (proof-of-possession of a key) from EAP ACR Values 1.0.
"""
import time

KEY_POSSESSION = {"hwk", "swk", "pop"}
WEAK_ONLY = {"pwd", "otp", "sms", "tel", "kba"}

TIER_POLICY = {
    # Privileged: hardware-bound key required (NIST SP 800-63B-4 AAL3)
    "T1": {"acr": {"phrh"}, "amr": {"hwk"}, "max_age": 3600},
    # Sensitive: any phishing-resistant key, synced passkeys allowed (AAL2)
    "T2": {"acr": {"phr", "phrh"}, "amr": None, "max_age": 8 * 3600},
}


def check(claims: dict, tier: str, now: float | None = None) -> tuple[bool, list[str]]:
    pol = TIER_POLICY[tier]
    now = now or time.time()
    reasons = []
    acr = claims.get("acr")
    amr = set(claims.get("amr") or [])
    if acr not in pol["acr"]:
        reasons.append(f"acr={acr!r} not in {sorted(pol['acr'])}")
    if not amr & KEY_POSSESSION:
        reasons.append(f"amr={sorted(amr)} has no key-possession method")
    if pol["amr"] and not pol["amr"] <= amr:
        reasons.append(f"amr={sorted(amr)} lacks {sorted(pol['amr'])}")
    if amr and amr <= WEAK_ONLY:
        reasons.append("only phishable factors were used")
    auth_time = claims.get("auth_time")
    if auth_time is None or now - auth_time > pol["max_age"]:
        reasons.append("auth_time missing or too old; step-up required")
    return (not reasons, reasons)
