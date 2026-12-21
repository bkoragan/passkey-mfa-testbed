"""Benchmark and security-verification harness for the passkey testbed.

It drives a real Chromium browser with the Chrome DevTools WebAuthn *virtual
authenticator* (a software CTAP2 authenticator built into Chromium), so every
ceremony goes through the browser's genuine WebAuthn implementation, including
its origin and rpId checks.

Measured (Part A of Section V):
  * registration and authentication latency, split into options fetch,
    browser+authenticator ceremony, and server verification;
  * payload sizes (options, credential JSON, attestation object);
  * server-side cryptographic verification time;
  * a security matrix: AiTM relay of passkey sign-in (with and without rpId
    rewriting), AiTM relay of password+TOTP sign-in, assertion replay,
    tampered clientData origin, and missing user verification.

Usage:  python bench.py --runs 50 --out ../results
"""
import argparse
import asyncio
import json
import os
import platform
import statistics
import time

import pyotp
import requests
from playwright.async_api import async_playwright

AUTHENTICATORS = {
    # Device-bound roaming security key (e.g. a FIDO2 USB key)
    "security_key": {"protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "usb",
                     "hasResidentKey": True, "hasUserVerification": True,
                     "isUserVerified": True, "automaticPresenceSimulation": True},
    # Internal-transport (platform-style) authenticator, device-bound: NOT a synced passkey
    "internal": {"protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "internal",
                 "hasResidentKey": True, "hasUserVerification": True,
                 "isUserVerified": True, "automaticPresenceSimulation": True},
}
# Synced-passkey stand-in: sets the WebAuthn Backup Eligible (BE) and Backup State (BS) flags.
SYNCED_LIKE = {**AUTHENTICATORS["internal"], "defaultBackupEligibility": True, "defaultBackupState": True}
# Same flags on a roaming (USB) authenticator, so the T1 request (cross-platform) reaches the RP's BE check.
SYNCED_LIKE_ROAMING = {**AUTHENTICATORS["security_key"], "defaultBackupEligibility": True, "defaultBackupState": True}


def cpu_model():
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def summarize(xs):
    xs = sorted(xs)
    if not xs:
        return {}
    p = lambda q: xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]
    return {"n": len(xs), "median": statistics.median(xs), "mean": statistics.fmean(xs),
            "p95": p(0.95), "min": xs[0], "max": xs[-1],
            "stdev": statistics.stdev(xs) if len(xs) > 1 else 0.0}


async def new_page_with_authenticator(browser, kind):
    ctx = await browser.new_context()
    page = await ctx.new_page()
    cdp = await ctx.new_cdp_session(page)
    await cdp.send("WebAuthn.enable")
    opts = {"synced_like": SYNCED_LIKE, "synced_like_roaming": SYNCED_LIKE_ROAMING}.get(kind) or AUTHENTICATORS[kind]
    auth = await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": opts})
    return ctx, page, cdp, auth["authenticatorId"]


async def latency_runs(browser, base, kind, runs):
    ctx, page, cdp, aid = await new_page_with_authenticator(browser, kind)
    await page.goto(base + "/")
    reg, auth, failures = [], [], []
    for i in range(runs + 2):                      # first 2 runs are warm-up, discarded
        r = await page.evaluate("u => registerPasskey(u)", f"{kind}-user-{i}-{time.time_ns()}")
        a = await page.evaluate("() => loginPasskey()") if r.get("ok") else {"ok": False}
        if not (r.get("ok") and a.get("ok")):
            failures.append({"reg": r, "auth": a})
            continue
        if i >= 2:
            reg.append(r)
            auth.append(a)
        # Keep one credential per authenticator so discoverable sign-in stays unambiguous.
        await cdp.send("WebAuthn.clearCredentials", {"authenticatorId": aid})
    await ctx.close()
    pick = lambda rows, k: summarize([row[k] for row in rows])
    srv = lambda rows: summarize([row["server"]["verify_ms"] for row in rows])
    return {
        "credential_id_bytes": summarize([row["server"]["credential_id_bytes"] for row in reg]),
        "aaguid": reg[0]["server"]["aaguid"] if reg else None,
        "registration": {"total_ms": pick(reg, "total_ms"), "options_ms": pick(reg, "options_ms"),
                         "ceremony_ms": pick(reg, "ceremony_ms"), "verify_rt_ms": pick(reg, "verify_rt_ms"),
                         "server_verify_ms": srv(reg), "payload_bytes": pick(reg, "payload_bytes"),
                         "options_bytes": pick(reg, "options_bytes"),
                         "attestation_object_b64url_len": pick(reg, "attestation_object_b64url_len"),
                         "attestation_fmt": reg[0]["server"]["fmt"] if reg else None,
                         "public_key_bytes": reg[0]["server"]["public_key_bytes"] if reg else None},
        "authentication": {"total_ms": pick(auth, "total_ms"), "options_ms": pick(auth, "options_ms"),
                           "ceremony_ms": pick(auth, "ceremony_ms"), "verify_rt_ms": pick(auth, "verify_rt_ms"),
                           "server_verify_ms": srv(auth), "payload_bytes": pick(auth, "payload_bytes"),
                           "options_bytes": pick(auth, "options_bytes")},
        "failures": failures[:5], "failure_count": len(failures),
    }


def rp_direct(base_direct, host_header):
    s = requests.Session()
    s.headers["Host"] = host_header
    return s


async def security_matrix(browser, base, phish, base_direct, rp_host, phish_admin):
    out = {}
    ctx, page, cdp, aid = await new_page_with_authenticator(browser, "internal")
    await page.goto(base + "/")
    victim = f"victim-{time.time_ns()}"
    r = await page.evaluate("u => registerPasskey(u)", victim)
    assert r["ok"], r
    a = await page.evaluate("() => loginPasskey()")
    out["legitimate_passkey_login"] = {"blocked": not a["ok"], "expect_blocked": False,
                                       "detail": "genuine origin, user verified"}

    # 1. Replay of a captured, valid assertion
    rep = await page.evaluate("() => replayLastAssertion()")
    out["replay_with_new_challenge"] = {"blocked": not rep["server"].get("ok"), "detail": rep["server"].get("error")}
    rep2 = await page.evaluate("() => replayWithoutChallenge()")
    out["replay_without_challenge"] = {"blocked": not rep2["server"].get("ok"), "detail": rep2["server"].get("error")}

    # 2. Tampered clientDataJSON (attacker edits the signed data of a fresh assertion)
    t = await page.evaluate("o => tamperClientData('origin', o)", phish)
    out["tampered_origin"] = {"blocked": not t["server"].get("ok"), "detail": t["server"].get("error")}
    t = await page.evaluate("() => tamperClientData('integrity')")
    out["tampered_clientdata_signature"] = {"blocked": not t["server"].get("ok"), "detail": t["server"].get("error")}

    # 3. User verification missing (PIN/biometric not performed)
    await cdp.send("WebAuthn.setUserVerified", {"authenticatorId": aid, "isUserVerified": False})
    uv = await page.evaluate("() => loginPasskey()")
    out["no_user_verification"] = {"blocked": not uv.get("ok"),
                                   "detail": uv.get("error") or uv.get("server", {}).get("error")}
    await cdp.send("WebAuthn.setUserVerified", {"authenticatorId": aid, "isUserVerified": True})

    # 4. AiTM relay of passkey sign-in, same browser and authenticator, look-alike origin
    for rewrite in (False, True):
        requests.post(phish_admin, json={"rewrite_rpid": rewrite}, timeout=5)
        await page.goto(phish + "/")
        t0 = time.perf_counter()
        res = await page.evaluate("() => loginPasskey()")
        elapsed = (time.perf_counter() - t0) * 1e3
        cap = requests.get(phish_admin, timeout=5).json()["captured"]
        sess = [c for c in cap if c["type"] == "cookie" and c["set_cookie"].startswith("session=")]
        hijacked = False
        if sess:
            sid = sess[0]["set_cookie"].split(";")[0].split("=", 1)[1]
            me = rp_direct(base_direct, rp_host).get(base_direct + "/me", cookies={"session": sid}, timeout=5)
            hijacked = me.status_code == 200
        key = "aitm_passkey_rpid_rewritten" if rewrite else "aitm_passkey_relay"
        out[key] = {"blocked": not hijacked and not res.get("ok"), "session_captured": bool(sess),
                    "hijacked": hijacked, "detail": res.get("error") or res.get("server", {}).get("error"),
                    "rpId_seen_by_browser": res.get("rpId"), "origin": res.get("origin"),
                    "time_to_failure_ms": elapsed}
    requests.post(phish_admin, json={"rewrite_rpid": False}, timeout=5)
    await ctx.close()

    # 5. Baseline: AiTM relay of password + TOTP sign-in
    legacy_user = f"legacy-{time.time_ns()}"
    enr = rp_direct(base_direct, rp_host).post(base_direct + "/legacy/enroll",
                                               json={"username": legacy_user, "password": "Winter2026!"}, timeout=5).json()
    ctx = await browser.new_context()
    page = await ctx.new_page()
    await page.goto(phish + "/legacy/login")
    await page.fill("input[name=username]", legacy_user)
    await page.fill("input[name=password]", "Winter2026!")
    await page.fill("input[name=code]", pyotp.TOTP(enr["totp_secret"]).now())
    await page.click("#go")
    await page.wait_for_load_state()
    cap = requests.get(phish_admin, timeout=5).json()["captured"]
    sess = [c for c in cap if c["type"] == "cookie" and c["set_cookie"].startswith("session=")]
    hijacked = False
    if sess:
        sid = sess[0]["set_cookie"].split(";")[0].split("=", 1)[1]
        me = rp_direct(base_direct, rp_host).get(base_direct + "/me", cookies={"session": sid}, timeout=5)
        hijacked = me.status_code == 200 and me.json().get("username") == legacy_user
    out["aitm_password_totp_relay"] = {"blocked": not hijacked, "expect_blocked": False, "session_captured": bool(sess),
                                       "hijacked": hijacked,
                                       "credentials_captured": any(c["type"] == "form" for c in cap),
                                       "detail": "baseline: proxy captured password, TOTP and session cookie; cookie reused at genuine RP" if hijacked else "baseline relay did not capture a usable session"}
    await ctx.close()
    out["mfa_fatigue"] = {"blocked": True, "not_tested": True,
                          "detail": "by design, not tested: no push channel exists; "
                          "every assertion requires a local user gesture bound to the requesting origin"}

    # 6. Tier enforcement at enrollment: AAL3 (T1) needs a device-bound key (BE=0) on the AAGUID allow-list
    for kind, tier, key, expect_blocked in (("security_key", "T1", "t1_enroll_device_bound_key", False),
                                            ("synced_like_roaming", "T1", "t1_enroll_backup_eligible", True),
                                            ("synced_like", "T2", "t2_enroll_backup_eligible", False)):
        ctx, page, cdp, aid = await new_page_with_authenticator(browser, kind)
        await page.goto(base + "/")
        r = await page.evaluate("([u, t]) => registerPasskey(u, t)", [f"{key}-{time.time_ns()}", tier])
        entry = {"blocked": not r.get("ok"), "expect_blocked": expect_blocked,
                 "backup_eligible": r.get("server", {}).get("backup_eligible"),
                 "backup_state": r.get("server", {}).get("backup_state"),
                 "aaguid": r.get("server", {}).get("aaguid"),
                 "detail": r.get("server", {}).get("error") or r.get("error") or
                 f"enrolled at {tier}; BE={r.get('server', {}).get('backup_eligible')}"}
        if r.get("ok"):
            a = await page.evaluate("() => loginPasskey()")
            me = await page.evaluate("() => fetch('/me').then(x => x.json())")
            entry["session_amr"] = me.get("amr")
            entry["detail"] += f"; sign-in ok={a.get('ok')}, session amr={me.get('amr')}"
        out[key] = entry
        await ctx.close()
    return out


def to_markdown(res):
    L = ["# Testbed results", "", f"Environment: `{json.dumps(res['environment'])}`", "",
         "## Latency and payload (median / p95)", "",
         "| Authenticator | Ceremony | Total ms | Browser+authenticator ms | Server verify ms | Credential JSON bytes |",
         "|---|---|---|---|---|---|"]
    for kind, r in res["latency"].items():
        for cer in ("registration", "authentication"):
            x = r[cer]
            L.append(f"| {kind} | {cer} | {x['total_ms']['median']:.1f} / {x['total_ms']['p95']:.1f} | "
                     f"{x['ceremony_ms']['median']:.1f} / {x['ceremony_ms']['p95']:.1f} | "
                     f"{x['server_verify_ms']['median']:.2f} / {x['server_verify_ms']['p95']:.2f} | "
                     f"{x['payload_bytes']['median']:.0f} |")
    L += ["", "## Security verification matrix", "",
          "| Test | Outcome | Expected | Detail |", "|---|---|---|---|"]
    for k, v in res["security"].items():
        exp = v.get("expect_blocked", True)
        if k.startswith("aitm_password"):
            got = "rejected" if v["blocked"] else "attack succeeded"
            want = "attack succeeds (legacy baseline)"
        elif v.get("not_tested"):
            got, want = "not tested (by design)", "n/a"
        else:
            got = "rejected" if v["blocked"] else ("**ATTACK SUCCEEDED**" if exp else "accepted")
            want = "rejected" if exp else "accepted"
        L.append(f"| {k} | {got} | {want} | {str(v.get('detail'))[:110]} |")
    return "\n".join(L) + "\n"


def to_latex(res):
    rows = []
    for kind, r in res["latency"].items():
        name = "Security key" if kind == "security_key" else "Internal (no sync)"
        for cer, lab in (("registration", "Reg."), ("authentication", "Auth.")):
            x = r[cer]
            rows.append(f"{name} & {lab} & {x['total_ms']['median']:.1f} & {x['total_ms']['p95']:.1f} & "
                        f"{x['ceremony_ms']['median']:.1f} & {x['server_verify_ms']['median']:.2f} & "
                        f"{x['payload_bytes']['median']:.0f} \\\\")
    return "\n".join(rows) + "\n"


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=50)
    ap.add_argument("--base", default=os.environ.get("RP_BASE", "http://rp.localhost:8000"))
    ap.add_argument("--phish", default=os.environ.get("PHISH_BASE", "http://login-rp.localhost:8081"))
    ap.add_argument("--rp-direct", default=os.environ.get("RP_DIRECT", "http://127.0.0.1:8000"))
    ap.add_argument("--out", default=os.environ.get("OUT_DIR", "../results"))
    ap.add_argument("--chrome", default=os.environ.get("CHROME_PATH"))
    args = ap.parse_args()
    phish_admin = args.phish.replace("login-rp.localhost", "127.0.0.1") + "/__aitm"
    rp_host = args.base.split("//", 1)[1]
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True, executable_path=args.chrome or None)
        res = {"environment": {"browser": browser.version, "python": platform.python_version(),
                               "machine": platform.machine(), "system": platform.system(),
                               "cpu_count": os.cpu_count(), "cpu_model": cpu_model(), "runs": args.runs,
                               "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
               "latency": {}, "security": {}}
        for kind in AUTHENTICATORS:
            res["latency"][kind] = await latency_runs(browser, args.base, kind, args.runs)
        res["security"] = await security_matrix(browser, args.base, args.phish, args.rp_direct, rp_host, phish_admin)
        await browser.close()
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "results.json"), "w") as f:
        json.dump(res, f, indent=2)
    with open(os.path.join(args.out, "results.md"), "w") as f:
        f.write(to_markdown(res))
    with open(os.path.join(args.out, "latency_rows.tex"), "w") as f:
        f.write(to_latex(res))
    print(to_markdown(res))


if __name__ == "__main__":
    asyncio.run(main())
