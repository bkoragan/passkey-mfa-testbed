# Testbed results

Environment: `{"browser": "131.0.6778.33", "python": "3.12.3", "machine": "x86_64", "system": "Linux", "cpu_count": 4, "cpu_model": "Intel(R) Xeon(R) Processor @ 2.30GHz", "runs": 50, "timestamp_utc": "2026-12-21T06:13:37Z"}`

## Latency and payload (median / p95)

| Authenticator | Ceremony | Total ms | Browser+authenticator ms | Server verify ms | Credential JSON bytes |
|---|---|---|---|---|---|
| security_key | registration | 5.7 / 6.7 | 0.8 / 1.1 | 0.17 / 0.22 | 1180 |
| security_key | authentication | 5.6 / 6.3 | 0.6 / 0.7 | 0.32 / 0.42 | 712 |
| internal | registration | 3.9 / 4.7 | 0.6 / 0.7 | 0.11 / 0.17 | 1179 |
| internal | authentication | 3.8 / 4.4 | 0.4 / 0.5 | 0.22 / 0.28 | 706 |

## Security verification matrix

| Test | Outcome | Expected | Detail |
|---|---|---|---|
| legitimate_passkey_login | accepted | accepted | genuine origin, user verified |
| replay_with_new_challenge | rejected | rejected | InvalidAuthenticationResponse: Client data challenge was not expected challenge |
| replay_without_challenge | rejected | rejected | no pending challenge (replay or expired) |
| tampered_origin | rejected | rejected | InvalidAuthenticationResponse: Unexpected client data origin "http://login-rp.localhost:8081", expected "http: |
| tampered_clientdata_signature | rejected | rejected | InvalidAuthenticationResponse: Could not verify authentication signature |
| no_user_verification | rejected | rejected | NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sct |
| aitm_passkey_relay | rejected | rejected | SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. |
| aitm_passkey_rpid_rewritten | rejected | rejected | NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sct |
| aitm_password_totp_relay | attack succeeded | attack succeeds (legacy baseline) | baseline: proxy captured password, TOTP and session cookie; cookie reused at genuine RP |
| mfa_fatigue | not tested (by design) | n/a | by design, not tested: no push channel exists; every assertion requires a local user gesture bound to the requ |
| t1_enroll_device_bound_key | accepted | accepted | enrolled at T1; BE=False; sign-in ok=True, session amr=['hwk', 'user'] |
| t1_enroll_backup_eligible | rejected | rejected | T1 refused: authenticator is backup-eligible (BE=1), i.e. syncable |
| t2_enroll_backup_eligible | accepted | accepted | enrolled at T2; BE=True; sign-in ok=True, session amr=['pop', 'user'] |
