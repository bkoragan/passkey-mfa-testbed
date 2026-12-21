"""Reference WebAuthn Relying Party (RP) for the passkey migration testbed.

It offers two sign-in methods on purpose:
  * a phishing-resistant passkey sign-in (W3C WebAuthn, verified with py_webauthn), and
  * a legacy password + TOTP sign-in, kept only as the baseline that the
    Adversary-in-the-Middle (AiTM) experiment attacks.

Every verify endpoint reports how long the server-side cryptographic check took,
so the benchmark can separate verification cost from network and browser time.
All state is in memory; this is a test fixture, not a production server.
"""
import json
import os
import secrets
import time

import pyotp
from fastapi import FastAPI, Form, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorAttachment,
    CredentialDeviceType,
    PublicKeyCredentialHint,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

RP_ID = os.environ.get("RP_ID", "rp.localhost")
RP_NAME = os.environ.get("RP_NAME", "Regional Org (testbed)")
ORIGIN = os.environ.get("RP_ORIGIN", "http://rp.localhost:8000")
ATTESTATION = AttestationConveyancePreference(os.environ.get("ATTESTATION", "none"))
ALGS = [COSEAlgorithmIdentifier.ECDSA_SHA_256, COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256]
# T1 (AAL3) enrollment accepts only device-bound authenticators whose AAGUID is on this list.
# Default: the AAGUID of Chromium's DevTools virtual authenticator, standing in for a FIDO-certified key.
# Production must also validate the attestation chain against the FIDO Metadata Service;
# an AAGUID without a validated chain is self-asserted.
T1_AAGUIDS = {a.strip().lower() for a in os.environ.get(
    "T1_AAGUIDS", "01020304-0506-0708-0102-030405060708").split(",") if a.strip()}

app = FastAPI()
USERS: dict[str, dict] = {}        # username -> {id, credentials: [...], password, totp_secret}
FLOWS: dict[str, dict] = {}        # flow id (cookie) -> {challenge, username}
SESSIONS: dict[str, dict] = {}     # session id (cookie) -> {username, amr}


def _user(name: str) -> dict:
    if name not in USERS:
        USERS[name] = {"id": secrets.token_bytes(32), "credentials": [], "password": None, "totp_secret": None}
    return USERS[name]


def _new_flow(resp: Response, challenge: bytes, username: str | None, **extra) -> None:
    fid = secrets.token_urlsafe(16)
    FLOWS[fid] = {"challenge": challenge, "username": username, **extra}
    resp.set_cookie("wa_flow", fid, httponly=True, samesite="lax")


def _take_flow(req: Request) -> dict | None:
    # A challenge can be used once only: popping it is what defeats replay.
    return FLOWS.pop(req.cookies.get("wa_flow", ""), None)


def _new_session(resp: Response, username: str, amr: list[str]) -> str:
    sid = secrets.token_urlsafe(24)
    SESSIONS[sid] = {"username": username, "amr": amr, "t": time.time()}
    resp.set_cookie("session", sid, httponly=True, samesite="lax")
    return sid


@app.get("/", response_class=HTMLResponse)
def index():
    return FileResponse(os.path.join(os.path.dirname(__file__), "index.html"))


@app.get("/healthz")
def healthz():
    return {"ok": True, "rp_id": RP_ID, "origin": ORIGIN}


# ---------------- WebAuthn registration ----------------
@app.post("/webauthn/register/options")
async def register_options(req: Request):
    body = await req.json()
    user = _user(body["username"])
    tier = body.get("tier", "T2")
    t1 = tier == "T1"
    opts = generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_id=user["id"],
        user_name=body["username"],
        user_display_name=body["username"],
        # T1: ask for attestation and prefer a roaming security key; T2: no attestation, synced passkeys allowed
        attestation=AttestationConveyancePreference.DIRECT if t1 else ATTESTATION,
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM if t1 else None,
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        hints=[PublicKeyCredentialHint.SECURITY_KEY] if t1 else None,
        supported_pub_key_algs=ALGS,
        exclude_credentials=[PublicKeyCredentialDescriptor(id=c["id"]) for c in user["credentials"]],
        timeout=60000,
    )
    resp = JSONResponse(json.loads(options_to_json(opts)))
    _new_flow(resp, opts.challenge, body["username"], tier=tier)
    return resp


@app.post("/webauthn/register/verify")
async def register_verify(req: Request):
    raw = await req.body()
    flow = _take_flow(req)
    if not flow:
        return JSONResponse({"ok": False, "error": "no pending challenge"}, status_code=400)
    t0 = time.perf_counter()
    try:
        v = verify_registration_response(
            credential=raw.decode(),
            expected_challenge=flow["challenge"],
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            require_user_verification=True,
            supported_pub_key_algs=ALGS,
        )
    except Exception as e:  # noqa: BLE001 - report every rejection reason to the harness
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}",
                             "verify_ms": (time.perf_counter() - t0) * 1e3}, status_code=400)
    verify_ms = (time.perf_counter() - t0) * 1e3
    backup_eligible = v.credential_device_type == CredentialDeviceType.MULTI_DEVICE   # BE flag
    info = {"fmt": getattr(v.fmt, "value", v.fmt), "aaguid": v.aaguid,
            "backup_eligible": backup_eligible, "backup_state": v.credential_backed_up,  # BS flag
            "credential_id_bytes": len(v.credential_id), "public_key_bytes": len(v.credential_public_key)}
    tier = flow.get("tier", "T2")
    if tier == "T1":
        # SP 800-63B-4 Appendix B lets verifiers use BE to refuse syncable authenticators.
        if backup_eligible:
            return JSONResponse({"ok": False, "verify_ms": verify_ms, "error":
                                 "T1 refused: authenticator is backup-eligible (BE=1), i.e. syncable", **info},
                                status_code=400)
        if str(v.aaguid).lower() not in T1_AAGUIDS:
            return JSONResponse({"ok": False, "verify_ms": verify_ms, "error":
                                 f"T1 refused: AAGUID {v.aaguid} not on allow-list", **info}, status_code=400)
    _user(flow["username"])["credentials"].append(
        {"id": v.credential_id, "public_key": v.credential_public_key, "sign_count": v.sign_count,
         "tier": tier, "backup_eligible": backup_eligible}
    )
    return {"ok": True, "verify_ms": verify_ms, "tier": tier,
            "credential_id": bytes_to_base64url(v.credential_id), **info}


# ---------------- WebAuthn authentication ----------------
@app.post("/webauthn/login/options")
async def login_options(req: Request):
    opts = generate_authentication_options(
        rp_id=RP_ID, user_verification=UserVerificationRequirement.REQUIRED, timeout=60000
    )  # empty allowCredentials: discoverable credential (passkey) sign-in
    resp = JSONResponse(json.loads(options_to_json(opts)))
    _new_flow(resp, opts.challenge, None)
    return resp


def _find_credential(cred_id: bytes):
    for name, u in USERS.items():
        for c in u["credentials"]:
            if c["id"] == cred_id:
                return name, c
    return None, None


@app.post("/webauthn/login/verify")
async def login_verify(req: Request):
    raw = await req.body()
    flow = _take_flow(req)
    if not flow:
        return JSONResponse({"ok": False, "error": "no pending challenge (replay or expired)"}, status_code=400)
    cred = json.loads(raw)
    name, stored = _find_credential(base64url_to_bytes(cred["rawId"]))
    if not stored:
        return JSONResponse({"ok": False, "error": "unknown credential"}, status_code=400)
    t0 = time.perf_counter()
    try:
        v = verify_authentication_response(
            credential=cred,
            expected_challenge=flow["challenge"],
            expected_rp_id=RP_ID,
            expected_origin=ORIGIN,
            credential_public_key=stored["public_key"],
            credential_current_sign_count=stored["sign_count"],
            require_user_verification=True,
        )
    except Exception as e:  # noqa: BLE001
        return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}",
                             "verify_ms": (time.perf_counter() - t0) * 1e3}, status_code=400)
    verify_ms = (time.perf_counter() - t0) * 1e3
    stored["sign_count"] = v.new_sign_count
    # The signature counter is 0 for synced passkeys; py_webauthn accepts 0 when the stored count is also 0.
    resp = JSONResponse({"ok": True, "verify_ms": verify_ms, "username": name,
                         "user_verified": v.user_verified, "tier": stored["tier"],
                         "backup_eligible": v.credential_device_type == CredentialDeviceType.MULTI_DEVICE,
                         "backup_state": v.credential_backed_up})
    amr = ["hwk", "user"] if stored["tier"] == "T1" else ["pop", "user"]  # RFC 8176 hwk / EAP "pop"
    _new_session(resp, name, amr)
    return resp


# ---------------- Legacy baseline: password + TOTP ----------------
@app.post("/legacy/enroll")
async def legacy_enroll(req: Request):
    body = await req.json()
    u = _user(body["username"])
    u["password"] = body["password"]
    u["totp_secret"] = pyotp.random_base32()
    return {"ok": True, "totp_secret": u["totp_secret"]}


@app.get("/legacy/login", response_class=HTMLResponse)
def legacy_form():
    return """<!doctype html><title>Sign in</title><h1>Sign in (password + TOTP)</h1>
<form method=post action=/legacy/login>
<input name=username placeholder=username><input name=password type=password placeholder=password>
<input name=code placeholder="6-digit code"><button id=go>Sign in</button></form>"""


@app.post("/legacy/login")
def legacy_login(username: str = Form(...), password: str = Form(...), code: str = Form(...)):
    u = USERS.get(username)
    if not u or u["password"] != password or not pyotp.TOTP(u["totp_secret"]).verify(code, valid_window=1):
        return HTMLResponse("<p id=result>denied</p>", status_code=401)
    resp = RedirectResponse("/me", status_code=303)
    _new_session(resp, username, ["pwd", "otp"])
    return resp


@app.get("/me")
def me(req: Request):
    s = SESSIONS.get(req.cookies.get("session", ""))
    if not s:
        return JSONResponse({"authenticated": False}, status_code=401)
    return {"authenticated": True, **s}
