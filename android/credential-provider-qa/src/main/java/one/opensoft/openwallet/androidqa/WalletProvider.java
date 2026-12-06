package one.opensoft.openwallet.androidqa;

import android.app.PendingIntent;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import androidx.credentials.exceptions.ClearCredentialException;
import androidx.credentials.exceptions.CreateCredentialException;
import androidx.credentials.exceptions.GetCredentialException;
import androidx.credentials.provider.BeginCreateCredentialRequest;
import androidx.credentials.provider.BeginCreateCredentialResponse;
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialResponse;
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption;
import androidx.credentials.provider.CreateEntry;
import androidx.credentials.provider.CredentialEntry;
import androidx.credentials.provider.CredentialProviderService;
import androidx.credentials.provider.ProviderClearCredentialStateRequest;
import androidx.credentials.provider.PublicKeyCredentialEntry;
import androidx.credentials.webauthn.PublicKeyCredentialCreationOptions;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public final class WalletProvider extends CredentialProviderService {
    private final AtomicInteger nextRequest = new AtomicInteger();

    private PendingIntent approval(String purpose) {
        Intent intent = new Intent(this, WalletApproval.class).setAction(purpose);
        return PendingIntent.getActivity(this, nextRequest.incrementAndGet(), intent,
                PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_CANCEL_CURRENT);
    }

    @Override
    public void onBeginCreateCredentialRequest(BeginCreateCredentialRequest request,
            CancellationSignal signal,
            OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException> result) {
        if (signal.isCanceled()) return;
        try {
            android.util.Log.d("openWalletQA", "Received a Credential Manager query.");
            if (request instanceof BeginCreatePublicKeyCredentialRequest passkey
                    && WalletStore.isTestCaller(passkey.getCallingAppInfo())
                    && !new WalletStore(this).hasCredential()) {
                WalletStore.checkCreation(new PublicKeyCredentialCreationOptions(passkey.getRequestJson()));
                CreateEntry entry = new CreateEntry(WalletStore.ACCOUNT, approval(WalletApproval.CREATE),
                        "Store in openWallet QA", null, null, null, null, null, false);
                android.util.Log.d("openWalletQA", "Returning test creation entry.");
                result.onResult(new BeginCreateCredentialResponse(List.of(entry), null));
                return;
            }
        } catch (RuntimeException error) {
            android.util.Log.d("openWalletQA", "QA create query rejected: " + error.getClass().getSimpleName());
            // The QA provider declines malformed and out-of-scope requests.
        }
        result.onResult(new BeginCreateCredentialResponse());
    }

    @Override
    public void onBeginGetCredentialRequest(BeginGetCredentialRequest request, CancellationSignal signal,
            OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> result) {
        if (signal.isCanceled()) return;
        try {
            android.util.Log.d("openWalletQA", "Received a Credential Manager query.");
            WalletStore store = new WalletStore(this);
            if (WalletStore.isTestCaller(request.getCallingAppInfo()) && store.hasCredential()) {
                for (var option : request.getBeginGetCredentialOptions()) {
                    if (option instanceof BeginGetPublicKeyCredentialOption passkey
                            && store.matchesCredential(passkey.getRequestJson())) {
                        CredentialEntry entry = new PublicKeyCredentialEntry(this, WalletStore.ACCOUNT,
                                approval(WalletApproval.GET), passkey, "openWallet QA", null,
                                Icon.createWithResource(this, android.R.drawable.ic_lock_lock), false, false);
                        android.util.Log.d("openWalletQA", "Returning test sign-in entry.");
                        result.onResult(new BeginGetCredentialResponse(List.of(entry), List.of(), List.of(), null));
                        return;
                    }
                }
            }
        } catch (Exception error) {
            android.util.Log.d("openWalletQA", "QA sign-in query rejected: " + error.getClass().getSimpleName());
        }
        result.onResult(new BeginGetCredentialResponse());
    }

    @Override
    public void onClearCredentialStateRequest(ProviderClearCredentialStateRequest request,
            CancellationSignal signal, OutcomeReceiver<Void, ClearCredentialException> result) {
        if (!signal.isCanceled()) result.onResult(null);
    }
}
