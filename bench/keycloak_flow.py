"""End-to-end tests through Keycloak (the OIDC IdP and WebAuthn RP).

Phase 3, enrollment and recovery
  * The service desk issues an enrollment link (Keycloak execute-actions token,
    delivered by e-mail to Mailpit) that permits only passkey registration and
    expires after 10 minutes. No password exists in the realm.
  * Tests: an expired link is refused; whether a used link can be reused (with and
    without logging the user out); the link relayed through the AiTM proxy and then
    replayed by the attacker; and whether a bare username can start
    self-registration (pre-enrollment takeover).
  * Each link test runs twice: with Keycloak's built-in required action
    (webauthn-register-passwordless), whose links are reusable until they expire,
    and with the one-time wrapper from keycloak/onetime-enroll
    (webauthn-register-passwordless-once, isOneTimeAction() = true).

Phase 4, tiered sign-in
  * T2: passwordless passkey sign-in (acr=phr, amr=[pop]), repeated and timed.
  * T1: device-bound security key whose attestation AAGUID is on the realm's
    allow-list (acr=phrh, amr=[hwk]); an off-list AAGUID is refused at enrollment.
  * Tokens are checked with policy.py for both tiers.
  * AiTM: passkey sign-in through a look-alike reverse proxy.

T1 attestation is verified against the trust anchors passed with --truststore-paths
(here the Chromium virtual authenticator's self-signed batch certificate, never a
production root). `--scenario untrusted` runs against a second Keycloak that has the
same AAGUID allow-list but no trust anchors: the allow-listed key must be refused.
BE/BS flags are not checked by Keycloak; the FastAPI RP enforces BE=0 for T1.
"""
import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import statistics
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt
import requests
from playwright.async_api import async_playwright

import policy

REALM = "regional"
REDIRECT = "http://localhost:9999/cb"
ALLOWED_AAGUID = "01020304-0506-0708-0102-030405060708"   # Chromium virtual authenticator
OFF_LIST_AAGUID = "00000000-1111-2222-3333-444444444444"
BUILTIN_T2, ONCE_T2 = "webauthn-register-passwordless", "webauthn-register-passwordless-once"
BUILTIN_T1, ONCE_T1 = "webauthn-register", "webauthn-register-once"
AUTH = {
    "internal": {"protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "internal",
                 "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True,
                 "automaticPresenceSimulation": True},
    "security_key": {"protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "usb",
                     "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True,
                     "automaticPresenceSimulation": True},
}


class _Callback(BaseHTTPRequestHandler):
    """Stands in for the relying party's redirect endpoint; the harness reads the code from the URL."""
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"callback")

    def log_message(self, *a):
        pass


def start_callback_server():
    srv = HTTPServer(("127.0.0.1", 9999), _Callback)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def summarize(xs):
    xs = sorted(xs)
    return {"n": len(xs), "median": statistics.median(xs), "mean": statistics.fmean(xs),
            "stdev": statistics.stdev(xs) if len(xs) > 1 else 0.0,
            "p95": xs[int(round(0.95 * (len(xs) - 1)))], "min": xs[0], "max": xs[-1]}


class Admin:
    """Service-desk actions through the Keycloak admin REST API."""

    def __init__(self, direct, host, user, pw, mail_api):
        self.direct, self.h, self.mail = direct, {"Host": host}, mail_api
        tok = requests.post(f"{direct}/realms/master/protocol/openid-connect/token", headers=self.h, timeout=10,
                            data={"grant_type": "password", "client_id": "admin-cli",
                                  "username": user, "password": pw}).json()["access_token"]
        self.h["Authorization"] = f"Bearer {tok}"
        self.base = f"{direct}/admin/realms/{REALM}"

    def ensure_required_actions(self):
        """Register the one-time wrapper actions (provider JAR in /opt/keycloak/providers) if needed."""
        have = {a["alias"] for a in requests.get(f"{self.base}/authentication/required-actions",
                                                 headers=self.h, timeout=10).json()}
        for pid, name in ((ONCE_T2, "Register passkey (one-time link)"),
                          (ONCE_T1, "Register security key (one-time link)")):
            if pid not in have:
                requests.post(f"{self.base}/authentication/register-required-action",
                              json={"providerId": pid, "name": name}, headers=self.h,
                              timeout=10).raise_for_status()
        return sorted(a["alias"] for a in requests.get(f"{self.base}/authentication/required-actions",
                                                       headers=self.h, timeout=10).json())

    def uid(self, username):
        return requests.get(f"{self.base}/users", params={"username": username, "exact": "true"},
                            headers=self.h, timeout=10).json()[0]["id"]

    def credentials(self, username):
        return [c for c in requests.get(f"{self.base}/users/{self.uid(username)}/credentials",
                                        headers=self.h, timeout=10).json()]

    def reset(self, username):
        uid = self.uid(username)
        for c in self.credentials(username):
            requests.delete(f"{self.base}/users/{uid}/credentials/{c['id']}", headers=self.h, timeout=10)
        role = requests.get(f"{self.base}/roles/t1-key-enrolled", headers=self.h, timeout=10).json()
        requests.delete(f"{self.base}/users/{uid}/role-mappings/realm", json=[role], headers=self.h, timeout=10)
        requests.put(f"{self.base}/users/{uid}", json={"requiredActions": []}, headers=self.h, timeout=10)

    def revoke_links(self, username):
        """Log the user out (sets the user's not-before time). Measured: this does NOT invalidate an
        execute-actions link, which stays usable until it expires."""
        requests.post(f"{self.base}/users/{self.uid(username)}/logout", headers=self.h, timeout=10).raise_for_status()

    def grant_t1(self, username):
        role = requests.get(f"{self.base}/roles/t1-key-enrolled", headers=self.h, timeout=10).json()
        requests.post(f"{self.base}/users/{self.uid(username)}/role-mappings/realm", json=[role],
                      headers=self.h, timeout=10).raise_for_status()

    def set_t1_aaguids(self, aaguids):
        realm = requests.get(self.base, headers=self.h, timeout=10).json()
        realm["webAuthnPolicyAcceptableAaguids"] = aaguids
        requests.put(self.base, json=realm, headers=self.h, timeout=10).raise_for_status()

    def send_enrollment_link(self, username, action, lifespan_s):
        """Issue a link that permits only `action` and expires after `lifespan_s`, after identity proofing
        (not modelled). With a built-in action the link can be used repeatedly until it expires;
        with a *-once action Keycloak accepts it only once."""
        requests.delete(f"{self.mail}/api/v1/messages", timeout=10)
        r = requests.put(f"{self.base}/users/{self.uid(username)}/execute-actions-email",
                         params={"lifespan": lifespan_s}, json=[action], headers=self.h, timeout=10)
        r.raise_for_status()
        for _ in range(50):
            msgs = requests.get(f"{self.mail}/api/v1/messages", timeout=10).json().get("messages", [])
            if msgs:
                body = requests.get(f"{self.mail}/api/v1/message/{msgs[0]['ID']}", timeout=10).json()
                m = re.search(r"(https?://[^\s\"<>]+/login-actions/action-token\?[^\s\"<>]+)", body.get("Text", ""))
                if m:
                    return m.group(1).replace("&amp;", "&")
            time.sleep(0.2)
        raise RuntimeError("enrollment e-mail not received")


def pkce():
    v = secrets.token_urlsafe(48)
    c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    return v, c


def auth_url(base, client, challenge, acr):
    q = {"client_id": client, "response_type": "code", "scope": "openid", "redirect_uri": REDIRECT,
         "code_challenge": challenge, "code_challenge_method": "S256", "state": secrets.token_urlsafe(8),
         "acr_values": acr}
    return f"{base}/realms/{REALM}/protocol/openid-connect/auth?{urllib.parse.urlencode(q)}"


def exchange(kc_direct, kc_host, client, secret, verifier, code):
    r = requests.post(f"{kc_direct}/realms/{REALM}/protocol/openid-connect/token", headers={"Host": kc_host},
                      timeout=10, data={"grant_type": "authorization_code", "code": code,
                                        "redirect_uri": REDIRECT, "client_id": client,
                                        "client_secret": secret, "code_verifier": verifier})
    r.raise_for_status()
    tok = r.json()
    return jwt.decode(tok["id_token"], options={"verify_signature": False}), tok


async def browser_page(browser, kind):
    ctx = await browser.new_context()
    page = await ctx.new_page()
    cdp = await ctx.new_cdp_session(page)
    await cdp.send("WebAuthn.enable")
    await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": AUTH[kind]})
    # Each registration gets its own label, so a reused link is not masked by a duplicate-name error.
    page.on("dialog", lambda d: asyncio.ensure_future(d.accept(f"key-{secrets.token_hex(3)}")))
    return ctx, page


async def body_text(page):
    try:
        return re.sub(r"\s+", " ", await page.inner_text("body"))[:200]
    except Exception:  # noqa: BLE001
        return ""


async def use_enrollment_link(page, link):
    """Open a link as the user would, pass the confirmation page, register. Returns (ok, text)."""
    posted = []
    page.on("request", lambda r: posted.append(urllib.parse.parse_qs(r.post_data or "").get("error", [""])[0])
            if r.method == "POST" else None)
    await page.goto(link)
    proceed = page.get_by_text("Click here to proceed")
    if await proceed.count():
        await proceed.first.click()
        await page.wait_for_load_state()
    if not await page.locator("#registerWebAuthn").count():
        return False, await body_text(page)
    await page.click("#registerWebAuthn")
    await page.wait_for_load_state()
    await page.wait_for_timeout(500)
    text = await body_text(page)
    err = next((e for e in posted if e), None)
    ok = err is None and "updated" in text.lower()
    return ok, (err + " | " if err else "") + text


async def sign_in(page, kc, client, acr, username):
    v, c = pkce()
    await page.context.clear_cookies()
    t0 = time.perf_counter()
    await page.goto(auth_url(kc, client, c, acr))
    await page.fill("#username", username)
    await page.click("#kc-login")
    try:
        await page.click("#authenticateWebAuthnButton", timeout=8000)
        await page.wait_for_url(f"{REDIRECT}*", timeout=15000)
    except Exception as e:  # noqa: BLE001
        raise RuntimeError(f"{client} sign-in for {username} failed at {page.url[:100]}: {await body_text(page)}") from e
    ms = (time.perf_counter() - t0) * 1e3
    code = urllib.parse.parse_qs(urllib.parse.urlparse(page.url).query)["code"][0]
    return ms, v, code


async def try_username_only(page, kc, client, acr, username):
    """Pre-enrollment takeover attempt: attacker knows only the victim's username."""
    v, c = pkce()
    await page.context.clear_cookies()
    await page.goto(auth_url(kc, client, c, acr))
    await page.fill("#username", username)
    await page.click("#kc-login")
    await page.wait_for_load_state()
    reg = await page.locator("#registerWebAuthn").count()
    return {"blocked": not reg, "detail": "registration page offered" if reg else await body_text(page)}


async def link_tests(res, admin, browser, alice, attacker, action, sfx, kc_host, phish_host):
    """Enrollment-link tests for one required action. sfx '' = built-in, '_once' = one-time wrapper."""
    once = bool(sfx)
    sec = res["security"]
    admin.reset("alice")
    link = admin.send_enrollment_link("alice", action, 600)
    ok, detail = await use_enrollment_link(alice, link)
    res["enrollment"][f"alice_T2{sfx}"] = {"ok": ok, "action": action, "detail": detail}
    # Attacker who later obtains the used link (mailbox access, forwarded mail, proxy log)
    ok2, detail2 = await use_enrollment_link(attacker, link)
    sec[f"enrollment_link_reuse_without_revocation{sfx}"] = {
        "blocked": not ok2, "expect_blocked": once, "action": action, "detail": detail2,
        "credentials_registered": [c["type"] for c in admin.credentials("alice")]}
    admin.reset("alice")
    link = admin.send_enrollment_link("alice", action, 600)
    ok, detail = await use_enrollment_link(alice, link)
    admin.revoke_links("alice")            # try to close the enrollment by logging the user out
    ok2, detail2 = await use_enrollment_link(attacker, link)
    sec[f"enrollment_link_reuse_after_user_logout{sfx}"] = {
        "blocked": not ok2, "expect_blocked": once, "action": action, "detail": detail2,
        "credentials_registered": [c["type"] for c in admin.credentials("alice")]}

    link = admin.send_enrollment_link("carol", action, 5)
    await asyncio.sleep(8)
    ok3, detail3 = await use_enrollment_link(attacker, link)
    sec[f"enrollment_link_expired{sfx}"] = {"blocked": not ok3, "action": action, "detail": detail3}
    admin.reset("carol")

    # AiTM relay of the enrollment link: victim opens it through the look-alike proxy
    admin.reset("mallory-target")
    link = admin.send_enrollment_link("mallory-target", action, 600)
    victim_ctx, victim = await browser_page(browser, "internal")
    ok4, detail4 = await use_enrollment_link(victim, link.replace(kc_host, phish_host))
    sec[f"aitm_enrollment_victim{sfx}"] = {
        "blocked": not ok4, "action": action, "detail": detail4,
        "credentials_registered": [c["type"] for c in admin.credentials("mallory-target")]}
    # ... then the attacker replays the captured link directly at the genuine IdP
    ok5, detail5 = await use_enrollment_link(attacker, link)
    # Measured: Keycloak spends a one-time token only when the required action completes. The victim's
    # registration through the proxy failed, so the captured link is still unspent and the attacker can
    # redeem it once. Residual risk, mitigated by short lifespans and the enrollment notification.
    sec[f"aitm_enrollment_link_replay{sfx}"] = {
        "blocked": not ok5, "expect_blocked": False, "action": action, "detail": detail5,
        "credentials_registered": [c["type"] for c in admin.credentials("mallory-target")]}
    await victim_ctx.close()
    admin.reset("mallory-target")


async def untrusted_scenario(args, admin):
    """Allow-listed AAGUID, but the realm has no trust anchor for its attestation certificate."""
    admin.reset("carol")
    admin.set_t1_aaguids([ALLOWED_AAGUID])
    out = {"idp": "keycloak", "scenario": "untrusted-attestation", "kc": args.kc}
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, executable_path=args.chrome or None)
        ctx, page = await browser_page(browser, "security_key")
        link = admin.send_enrollment_link("carol", ONCE_T1, 600)
        ok, detail = await use_enrollment_link(page, link)
        out["t1_enroll_untrusted_attestation"] = {
            "blocked": not ok, "aaguid": ALLOWED_AAGUID, "detail": detail,
            "credentials_registered": [c["type"] for c in admin.credentials("carol")]}
        await ctx.close()
        await browser.close()
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "keycloak_untrusted.json"), "w") as f:
        json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--kc", default=os.environ.get("KC_BASE", "http://kc.localhost:8080"))
    ap.add_argument("--kc-direct", default=os.environ.get("KC_DIRECT", "http://127.0.0.1:8080"))
    ap.add_argument("--phish", default=os.environ.get("KC_PHISH_BASE", "http://login-kc.localhost:8082"))
    ap.add_argument("--mail", default=os.environ.get("MAIL_API", "http://127.0.0.1:8025"))
    ap.add_argument("--out", default=os.environ.get("OUT_DIR", "../results"))
    ap.add_argument("--chrome", default=os.environ.get("CHROME_PATH"))
    ap.add_argument("--admin-user", default=os.environ.get("KC_ADMIN", "admin"))
    ap.add_argument("--admin-password", default=os.environ.get("KC_ADMIN_PASSWORD", "admin"))
    ap.add_argument("--scenario", choices=["main", "untrusted"], default="main")
    args = ap.parse_args()
    kc_host = args.kc.split("//", 1)[1]
    phish_host = args.phish.split("//", 1)[1]
    admin = Admin(args.kc_direct, kc_host, args.admin_user, args.admin_password, args.mail)
    required_actions = admin.ensure_required_actions()
    if args.scenario == "untrusted":
        await untrusted_scenario(args, admin)
        return
    for u in ("alice", "bob", "carol", "mallory-target"):
        admin.reset(u)
    admin.set_t1_aaguids([ALLOWED_AAGUID])
    start_callback_server()
    info = requests.get(f"{args.kc_direct}/admin/serverinfo", headers=admin.h, timeout=10).json()
    res = {"idp": "keycloak", "keycloak_version": info.get("systemInfo", {}).get("version"),
           "runs": args.runs, "required_actions": required_actions,
           "enrollment": {}, "security": {}}

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, executable_path=args.chrome or None)
        res["browser"] = browser.version
        alice_ctx, alice = await browser_page(browser, "internal")
        attacker_ctx, attacker = await browser_page(browser, "internal")

        # ---- Pre-enrollment takeover: a username alone must not start registration
        res["security"]["preenrollment_takeover_T2"] = await try_username_only(attacker, args.kc, "rp-app", "phr", "alice")
        res["security"]["preenrollment_takeover_T1"] = await try_username_only(attacker, args.kc, "admin-app", "phrh", "bob")

        # ---- Phase 3: expiring enrollment link; built-in action vs one-time wrapper
        for action, sfx in ((BUILTIN_T2, ""), (ONCE_T2, "_once")):
            await link_tests(res, admin, browser, alice, attacker, action, sfx, kc_host, phish_host)
        admin.reset("alice")
        link = admin.send_enrollment_link("alice", ONCE_T2, 600)
        t0 = time.perf_counter()
        ok, detail = await use_enrollment_link(alice, link)
        res["enrollment"]["alice_T2"] = {"ok": ok, "action": ONCE_T2, "ms": (time.perf_counter() - t0) * 1e3,
                                         "detail": detail,
                                         "credentials": [c["type"] for c in admin.credentials("alice")]}

        # ---- T2 passwordless sign-in, repeated
        times = []
        for i in range(args.runs + 2):
            ms, v, code = await sign_in(alice, args.kc, "rp-app", "phr", "alice")
            if i >= 2:
                times.append(ms)
        claims, tok = exchange(args.kc_direct, kc_host, "rp-app", "testbed-only-secret", v, code)
        res["t2_signin_ms"] = summarize(times)
        res["t2_claims"] = {k: claims.get(k) for k in ("iss", "acr", "amr", "auth_time")}
        res["id_token_bytes"] = len(tok["id_token"])
        for tier in ("T2", "T1"):
            ok, why = policy.check(claims, tier)
            res["security"][f"t2_token_at_{tier}"] = {"blocked": not ok, "detail": why or "accepted"}

        # ---- T1: device-bound security key on the AAGUID allow-list
        bob_ctx, bob = await browser_page(browser, "security_key")
        link = admin.send_enrollment_link("bob", ONCE_T1, 600)
        ok, detail = await use_enrollment_link(bob, link)
        res["enrollment"]["bob_T1"] = {"ok": ok, "detail": detail,
                                       "credentials": [c["type"] for c in admin.credentials("bob")]}
        if res["enrollment"]["bob_T1"]["ok"]:
            admin.grant_t1("bob")   # service desk confirms the supervised enrollment
        times = []
        for i in range(args.runs + 2):
            ms, v, code = await sign_in(bob, args.kc, "admin-app", "phrh", "bob")
            if i >= 2:
                times.append(ms)
        claims, _ = exchange(args.kc_direct, kc_host, "admin-app", "testbed-only-secret-t1", v, code)
        res["t1_signin_ms"] = summarize(times)
        res["t1_claims"] = {k: claims.get(k) for k in ("acr", "amr", "auth_time")}
        ok, why = policy.check(claims, "T1")
        res["security"]["t1_token_at_T1"] = {"blocked": not ok, "expect_blocked": False, "detail": why or "accepted"}
        await bob_ctx.close()

        # T1 enrollment with an authenticator whose AAGUID is not on the allow-list
        admin.set_t1_aaguids([OFF_LIST_AAGUID])
        carol_ctx, carol = await browser_page(browser, "security_key")
        link = admin.send_enrollment_link("carol", ONCE_T1, 600)
        ok, detail = await use_enrollment_link(carol, link)
        res["security"]["t1_enroll_off_list_aaguid"] = {
            "blocked": not ok, "detail": detail,
            "credentials_registered": [c["type"] for c in admin.credentials("carol")]}
        admin.set_t1_aaguids([ALLOWED_AAGUID])
        await carol_ctx.close()

        # ---- AiTM relay of a T2 passkey sign-in
        aitm = {"phish_origin": args.phish}
        posted = []
        alice.on("request", lambda r: posted.append(urllib.parse.parse_qs(r.post_data or "").get("error", [""])[0])
                 if r.method == "POST" and "login-actions/authenticate" in r.url else None)
        phish_admin = args.phish.replace("login-kc.localhost", "127.0.0.1") + "/__aitm"
        requests.post(phish_admin, json={"rewrite_rpid": False}, timeout=5)
        await alice.context.clear_cookies()
        v, c = pkce()
        await alice.goto(auth_url(args.phish, "rp-app", c, "phr"))
        await alice.fill("#username", "alice")
        await alice.click("#kc-login")
        await alice.click("#authenticateWebAuthnButton", timeout=8000)
        try:
            await alice.wait_for_url(f"{REDIRECT}*", timeout=8000)
            aitm.update(blocked=False, detail="code issued through proxy")
        except Exception:  # noqa: BLE001
            aitm.update(blocked=True, detail=await body_text(alice))
        aitm["browser_webauthn_error"] = next((e for e in posted if e), None)
        cap = requests.get(phish_admin, timeout=5).json()["captured"]
        aitm["identity_cookie_captured"] = any(
            x["type"] == "cookie" and x["set_cookie"].startswith("KEYCLOAK_IDENTITY=")
            and not x["set_cookie"].startswith("KEYCLOAK_IDENTITY=;") for x in cap)
        res["security"]["aitm_signin_keycloak"] = aitm
        await alice_ctx.close()
        await attacker_ctx.close()
        await browser.close()

    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "keycloak_results.json"), "w") as f:
        json.dump(res, f, indent=2)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
