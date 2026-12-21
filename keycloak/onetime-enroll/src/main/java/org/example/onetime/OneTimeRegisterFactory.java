package org.example.onetime;

import org.keycloak.authentication.requiredactions.WebAuthnRegisterFactory;

/** One-time variant of "webauthn-register" (the T1 security-key policy); see OneTimePasswordlessRegisterFactory. */
public class OneTimeRegisterFactory extends WebAuthnRegisterFactory {

    public static final String PROVIDER_ID = "webauthn-register-once";

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayText() {
        return "Webauthn Register (one-time link)";
    }

    @Override
    public boolean isOneTimeAction() {
        return true;
    }
}
