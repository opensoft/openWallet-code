package one.opensoft.openwallet.androidqa;

import android.app.Activity;
import android.content.Intent;
import android.hardware.biometrics.BiometricManager.Authenticators;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.util.Log;
import androidx.credentials.CreatePublicKeyCredentialRequest;
import androidx.credentials.CreatePublicKeyCredentialResponse;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.GetPublicKeyCredentialOption;
import androidx.credentials.PublicKeyCredential;
import androidx.credentials.provider.PendingIntentHandler;
import androidx.credentials.webauthn.PublicKeyCredentialCreationOptions;

public final class WalletApproval extends Activity {
    static final String CREATE = "openwallet.qa.CREATE";
    static final String GET = "openwallet.qa.GET";
    private final CancellationSignal cancellation = new CancellationSignal();

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        setResult(RESULT_CANCELED);
        try {
            WalletStore store = new WalletStore(this);
            if (CREATE.equals(getIntent().getAction())) {
                var request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(getIntent());
                if (request != null && WalletStore.isTestCaller(request.getCallingAppInfo())
                        && request.getCallingRequest() instanceof CreatePublicKeyCredentialRequest passkey
                        && WalletStore.validClientHash(passkey.getClientDataHash()) && !store.hasCredential()) {
                    var options = new PublicKeyCredentialCreationOptions(passkey.getRequestJson());
                    WalletStore.checkCreation(options);
                    approve("Create test passkey", output -> PendingIntentHandler.setCreateCredentialResponse(output,
                            new CreatePublicKeyCredentialResponse(store.register(options, passkey.getClientDataHash()))));
                    return;
                }
            } else if (GET.equals(getIntent().getAction())) {
                var request = PendingIntentHandler.retrieveProviderGetCredentialRequest(getIntent());
                if (request != null && WalletStore.isTestCaller(request.getCallingAppInfo())) {
                    for (var option : request.getCredentialOptions()) {
                        if (option instanceof GetPublicKeyCredentialOption passkey
                                && WalletStore.validClientHash(passkey.getClientDataHash())
                                && store.acceptsAssertion(passkey.getRequestJson())) {
                            approve("Use test passkey", output -> PendingIntentHandler.setGetCredentialResponse(output,
                                    new GetCredentialResponse(new PublicKeyCredential(
                                            store.sign(passkey.getRequestJson(), passkey.getClientDataHash())))));
                            return;
                        }
                    }
                }
            }
        } catch (Exception error) {
            Log.w("openWalletQA", "Invalid credential request: " + error.getClass().getSimpleName());
        }
        finish();
    }

    private interface Reply { void prepare(Intent output) throws Exception; }

    private void approve(String operation, Reply reply) {
        BiometricPrompt prompt = new BiometricPrompt.Builder(this)
                .setTitle(operation + " in openWallet QA")
                .setSubtitle("Disposable localhost test account")
                .setAllowedAuthenticators(Authenticators.BIOMETRIC_STRONG | Authenticators.DEVICE_CREDENTIAL)
                .build();
        prompt.authenticate(cancellation, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
            @Override
            public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult authentication) {
                try {
                    Intent output = new Intent();
                    reply.prepare(output);
                    setResult(RESULT_OK, output);
                } catch (Exception error) {
                    Log.w("openWalletQA", "Could not complete credential operation: " + error.getClass().getSimpleName());
                }
                finish();
            }

            @Override
            public void onAuthenticationError(int code, CharSequence error) {
                finish();
            }
        });
    }

    @Override
    protected void onDestroy() {
        cancellation.cancel();
        super.onDestroy();
    }
}
