# Passkey and phishing-resistant MFA testbed

A local, reproducible testbed for the TENSYMP 2027 paper on moving a regional
organization to passkeys. It measures WebAuthn ceremony cost and checks, with a
real browser, that passkeys stop an Adversary-in-the-Middle (AiTM) proxy that
does capture a password + TOTP sign-in.

**Test fixture only.** It uses hard-coded test credentials, plain HTTP on
`*.localhost`, and in-memory state. Do not expose it to a network.

## Components

| Service | Origin | What it is |
|---|---|---|
| `rp` | http://rp.localhost:8000 | Reference WebAuthn relying party (FastAPI + py_webauthn). Also has a legacy password + TOTP sign-in as the attack baseline. |
| `keycloak` | http://kc.localhost:8080 | Keycloak (tested: 26.4.7), the OIDC IdP and WebAuthn RP, built from `keycloak/Dockerfile` with the one-time enrollment add-on (`keycloak/onetime-enroll`). Realm `regional` is imported from `keycloak/realm.json`. |
| `keycloak-untrusted` | http://kc.localhost:8083 | The same image and realm with **no** attestation trust anchors, for the negative T1 test. Started only by `run_all.sh`. |
| `aitm-rp` | http://login-rp.localhost:8081 | Evilginx-style reverse proxy in front of `rp`. It relays traffic, rewrites links and records cookies and form posts. |
| `aitm-kc` | http://login-kc.localhost:8082 | The same proxy in front of Keycloak. |
| `mailpit` | http://127.0.0.1:8025 | Catches the service desk's enrollment e-mails so the harness can read the link. |
| `bench` | n/a | Playwright + Chromium harness that uses Chromium's DevTools **virtual authenticator** (a software CTAP2 authenticator). |

All services share one network namespace, so Chromium's rule that `*.localhost`
resolves to loopback gives each component its own origin. `*.localhost` is a
secure context, so WebAuthn works without TLS.

## Run it

Requires Docker with Compose v2, about 3 GB of disk and free ports 8000, 8025, 8080, 8081, 8082, 8083, 9000 and 9001.
The first build downloads Maven dependencies for the Keycloak add-on.

The Keycloak tag is a parameter: `KEYCLOAK_TAG=26.4 KEYCLOAK_VERSION=26.4.7 ./run_all.sh`.
`KEYCLOAK_VERSION` must be the Maven version of the same release, because the add-on is compiled against it.
After Keycloak releases, rerun the suite; the link tests in particular depend on Keycloak internals.

```bash
./run_all.sh          # 50 runs per ceremony (default)
./run_all.sh 200      # more runs
docker compose down   # stop everything
```

Results go to `results/`:

| File | Contents |
|---|---|
| `results.md` | Latency table and security matrix, readable |
| `results.json` | All raw numbers, plus environment (browser version, CPU count, time) |
| `keycloak_results.json` | Keycloak version, end-to-end sign-in time, ID-token `acr`/`amr`, tier policy result, enrollment-link and AiTM results |
| `keycloak_untrusted.json` | Allow-listed key with an untrusted attestation certificate (expected: refused) |
| `crypto_results.json` | ES256 / EdDSA / RS256 sign and verify cost |
| `paper_tables.tex` | LaTeX rows to paste into Section V of `paper.tex` |

## What is measured

1. **Ceremony latency** (`bench.py`): registration and authentication, split into
   options fetch, browser + authenticator ceremony, and server verification,
   for a security-key profile (USB, device-bound) and a platform profile.
   Two warm-up runs are discarded.
2. **Payload size**: options JSON, credential JSON, attestation object.
3. **Server verification cost**: time inside `verify_*_response`.
4. **Security matrix** (`bench.py`):
   - passkey sign-in relayed through the AiTM proxy, as is and with the proxy rewriting `rpId` to its own domain;
   - password + TOTP sign-in relayed through the same proxy (baseline: the attack is expected to succeed);
   - replay of a captured assertion, with and without a new challenge;
   - `clientDataJSON` tampering (origin swap; other field, so that only the signature check catches it);
   - missing user verification.
5. **Tier enforcement at the RP** (`bench.py`): T1 enrollment needs `direct` attestation, an AAGUID
   on the allow-list (`T1_AAGUIDS`) and the WebAuthn Backup Eligible flag BE=0. A backup-eligible
   (syncable) authenticator is refused at T1 and accepted at T2.
6. **IdP path** (`keycloak_flow.py`):
   - Phase 3 enrollment. No password exists in the realm. The service desk issues an enrollment
     link (Keycloak execute-actions token, e-mailed to Mailpit) that permits only passkey
     registration and expires after 10 minutes. Tests: an expired link, reuse of a used link (with and
     without logging the user out), the link relayed through `aitm-kc` and then replayed by the
     attacker, and a pre-enrollment takeover attempt that uses only the username. The link tests run
     twice: with the built-in `webauthn-register-passwordless` action and with the one-time wrapper
     `webauthn-register-passwordless-once` (see below).
   - T2: passwordless sign-in (`acr=phr`, `amr=["pop"]`), repeated and timed.
   - T1: security key with `direct` attestation. Keycloak validates the attestation chain against
     its truststore (`keycloak/attestation-roots/`) and the AAGUID allow-list, and issues `acr=phrh`
     and `amr=["hwk"]`. An off-list AAGUID is refused, and so is an **on-list** AAGUID whose attestation
     certificate does not chain to a trusted root (`keycloak-untrusted`, `--scenario untrusted`).
     Keycloak does not check the BE/BS flags; BE=0 for T1 is enforced at the FastAPI RP. A conditional sub-flow denies T1 sign-in to users
     without the `t1-key-enrolled` role, which closes Keycloak's default behaviour of offering
     key registration to anyone who types an unenrolled username.
   - `policy.py` checks both tokens for both tiers, and AiTM sign-in runs through `aitm-kc`.
7. **Signature algorithms** (`crypto_micro.py`).

## Caveats to state in the paper

- The virtual authenticator answers instantly. Real hardware adds touch, PIN or
  biometric time (hundreds of ms to seconds), and humans add more. Testbed latency is
  the **protocol and verification overhead**, not user-perceived sign-in time.
  For human sign-in time, cite published studies.
- Everything runs on loopback, so network latency is close to zero.
- The T1 trust anchor is the self-signed batch certificate of Chromium's virtual authenticator
  (`keycloak/attestation-roots/`). In production, use vendor roots from the FIDO Metadata Service.
- Measured gap (Keycloak 26.4.7): an execute-actions link that carries only a built-in WebAuthn
  register action can be used repeatedly until it expires, and logging the user out does not revoke it.
  Root cause: `ExecuteActionsActionTokenHandler.canUseTokenRepeatedly()` returns true unless one of the
  link's required actions reports `isOneTimeAction() == true`, and the WebAuthn register factories do not.
  `keycloak/onetime-enroll` (two small `RequiredActionFactory` subclasses) adds
  `webauthn-register-passwordless-once` and `webauthn-register-once`, which differ only in returning true.
  With them a used link is refused ("Action expired").
- Residual risk, also measured: Keycloak spends a one-time token only when the action completes. A link
  that the victim opened through an AiTM proxy, where registration fails, is still unspent, and the
  attacker can redeem it once. Keep lifespans short, notify the user and the service desk on every new
  credential, and have the service desk confirm the credential count after a supervised enrollment.
- The "internal" profile is a device-bound internal-transport authenticator, not a synced passkey.
  The synced-passkey stand-in sets the BE/BS flags (`defaultBackupEligibility`).
- Credential JSON size varies by about 146 bytes because Chromium sometimes adds an
  `other_keys_can_be_added_here` member to clientDataJSON.

## Run without Docker (optional)

```bash
python -m venv venv && . venv/bin/activate
pip install -r rp/requirements.txt -r aitm/requirements.txt -r bench/requirements.txt
playwright install chromium
(cd rp && uvicorn app:app --port 8000) &
(cd aitm && python proxy.py) &
(cd aitm && UPSTREAM=http://127.0.0.1:8080 UPSTREAM_HOST=kc.localhost:8080 \
   PHISH_HOST=login-kc.localhost:8082 PORT=8082 python proxy.py) &
docker compose up -d --build keycloak mailpit   # Keycloak + add-on on 8080 with keycloak/realm.json
cd bench && python bench.py --runs 50 && python keycloak_flow.py && python crypto_micro.py && python make_tables.py
```
