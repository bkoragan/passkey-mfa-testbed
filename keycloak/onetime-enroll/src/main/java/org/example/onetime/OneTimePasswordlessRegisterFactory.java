package org.example.onetime;

import org.keycloak.authentication.requiredactions.WebAuthnPasswordlessRegisterFactory;

/**
 * Same as Keycloak's "webauthn-register-passwordless" required action, but marked one-time.
 *
 * Keycloak lets an execute-actions (enrollment) link be redeemed again and again until it expires,
 * unless at least one of its required actions reports isOneTimeAction() == true
 * (ExecuteActionsActionTokenHandler.canUseTokenRepeatedly). The built-in WebAuthn register actions
 * do not, so a captured link can register an attacker's passkey. Sending this action instead makes
 * the link single-use.
 */
public class OneTimePasswordlessRegisterFactory extends WebAuthnPasswordlessRegisterFactory {

    public static final String PROVIDER_ID = "webauthn-register-passwordless-once";

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayText() {
        return "Webauthn Register Passwordless (one-time link)";
    }

    @Override
    public boolean isOneTimeAction() {
        return true;
    }
}
