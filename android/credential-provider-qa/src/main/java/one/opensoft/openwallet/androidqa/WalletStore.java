package one.opensoft.openwallet.androidqa;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import androidx.credentials.provider.CallingAppInfo;
import androidx.credentials.webauthn.AuthenticatorAssertionResponse;
import androidx.credentials.webauthn.AuthenticatorAttestationResponse;
import androidx.credentials.webauthn.Cbor;
import androidx.credentials.webauthn.FidoPublicKeyCredential;
import androidx.credentials.webauthn.PublicKeyCredentialCreationOptions;
import androidx.credentials.webauthn.PublicKeyCredentialRequestOptions;
import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import org.json.JSONArray;
import org.json.JSONObject;

final class WalletStore {
    static final String ACCOUNT = "android-test@example.test";
    static final String ORIGIN = "https://localhost:48173";
    private static final String RP = "localhost";
    private static final String BROWSER = "com.android.chrome";
    private static final String ALIAS = "openwallet-qa-localhost";
    // Only the release Chrome certificate from Google's published privileged-app list.
    private static final String BROWSERS = """
            {"apps":[{"type":"android","info":{"package_name":"com.android.chrome","signatures":[
            {"build":"release","cert_fingerprint_sha256":"F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"}
            ]}}]}
            """;
    private final SharedPreferences metadata;

    WalletStore(Context context) {
        metadata = context.getSharedPreferences("passkey", Context.MODE_PRIVATE);
    }

    static boolean isTestCaller(CallingAppInfo caller) {
        if (caller == null || !BROWSER.equals(caller.getPackageName())) {
            android.util.Log.d("openWalletQA", "QA browser identity missing");
            return false;
        }
        String suppliedOrigin = caller.getOrigin(BROWSERS);
        boolean valid = ORIGIN.equals(suppliedOrigin) || (ORIGIN + "/").equals(suppliedOrigin);
        android.util.Log.d("openWalletQA", "QA browser has exact test origin: " + valid);
        return valid;
    }

    static boolean validClientHash(byte[] hash) {
        return hash != null && hash.length == 32;
    }

    boolean hasCredential() {
        return metadata.contains("id");
    }

    static void checkCreation(PublicKeyCredentialCreationOptions request) {
        var user = request.getUser();
        if (!RP.equals(request.getRp().getId()) || !ACCOUNT.equals(user.getName())
                || user.getId().length == 0 || user.getId().length > 64 || request.getChallenge().length != 32
                || request.getPubKeyCredParams().stream()
                    .noneMatch(parameter -> "public-key".equals(parameter.getType()) && parameter.getAlg() == -7)) {
            throw new IllegalArgumentException("Outside the QA profile");
        }
    }

    boolean matchesCredential(String json) throws Exception {
        return matchesCredential(new JSONObject(json));
    }

    private boolean matchesCredential(JSONObject request) throws Exception {
        if (!hasCredential() || !RP.equals(request.optString("rpId"))) return false;
        JSONArray allow = request.optJSONArray("allowCredentials");
        if (allow == null || allow.length() == 0) return true;
        for (int index = 0; index < allow.length(); index++) {
            JSONObject entry = allow.getJSONObject(index);
            if ("public-key".equals(entry.getString("type"))
                    && metadata.getString("id", "").equals(entry.getString("id"))) return true;
        }
        return false;
    }

    String register(PublicKeyCredentialCreationOptions request, byte[] clientHash) throws Exception {
        checkCreation(request);
        synchronized (WalletStore.class) {
            KeyStore keys = keyStore();
            if (hasCredential() || keys.containsAlias(ALIAS)) throw new IllegalStateException("Test key already exists");
            byte[] id = new byte[32];
            new SecureRandom().nextBytes(id);
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            generator.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setUserAuthenticationRequired(true)
                    .setUserAuthenticationParameters(30, KeyProperties.AUTH_BIOMETRIC_STRONG
                            | KeyProperties.AUTH_DEVICE_CREDENTIAL)
                    .build());
            try {
                var key = generator.generateKeyPair();
                var point = ((ECPublicKey) key.getPublic()).getW();
                // COSE keys in CTAP2 canonical CBOR order.
                Map<Integer, Object> parameters = new LinkedHashMap<>();
                parameters.put(1, 2);
                parameters.put(3, -7);
                parameters.put(-1, 1);
                parameters.put(-2, coordinate(point.getAffineX()));
                parameters.put(-3, coordinate(point.getAffineY()));
                byte[] cose = new Cbor().encode(parameters);
                var attestation = new AuthenticatorAttestationResponse(request, id, cose, ORIGIN,
                        true, true, false, false, BROWSER, clientHash);
                JSONObject credential = new JSONObject(new FidoPublicKeyCredential(id, attestation, "platform").json());
                JSONObject response = credential.getJSONObject("response");
                Map<?, ?> statement = (Map<?, ?>) new Cbor().decode(attestation.getAttestationObject());
                response.put("authenticatorData", encode((byte[]) statement.get("authData")));
                response.put("publicKeyAlgorithm", -7);
                response.put("publicKey", encode(key.getPublic().getEncoded()));
                response.put("transports", new JSONArray().put("internal"));
                if (!metadata.edit().putString("id", encode(id)).putString("origin", ORIGIN)
                        .putString("userHandle", encode(request.getUser().getId())).commit()) {
                    throw new IllegalStateException("Could not store test passkey metadata");
                }
                return credential.toString();
            } catch (Exception error) {
                keys.deleteEntry(ALIAS);
                throw error;
            }
        }
    }

    boolean acceptsAssertion(String json) throws Exception {
        JSONObject request = new JSONObject(json);
        return matchesCredential(request) && decode(request.getString("challenge")).length == 32;
    }

    String sign(String json, byte[] clientHash) throws Exception {
        if (!validClientHash(clientHash) || !acceptsAssertion(json)) {
            throw new IllegalArgumentException("Outside the QA profile");
        }
        var options = new PublicKeyCredentialRequestOptions(json);
        byte[] id = decode(metadata.getString("id", ""));
        byte[] userHandle = decode(metadata.getString("userHandle", ""));
        var assertion = new AuthenticatorAssertionResponse(options, id, ORIGIN,
                true, true, false, false, userHandle, BROWSER, clientHash);
        var signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign((PrivateKey) keyStore().getKey(ALIAS, null));
        signature.update(assertion.dataToSign());
        assertion.setSignature(signature.sign());
        return new FidoPublicKeyCredential(id, assertion, "platform").json();
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore keys = KeyStore.getInstance("AndroidKeyStore");
        keys.load(null);
        return keys;
    }

    private static byte[] coordinate(BigInteger value) {
        byte[] input = value.toByteArray();
        if (input.length > 32) return Arrays.copyOfRange(input, input.length - 32, input.length);
        byte[] output = new byte[32];
        System.arraycopy(input, 0, output, output.length - input.length, input.length);
        return output;
    }

    private static int flags() { return Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING; }
    private static byte[] decode(String value) { return Base64.decode(value, flags()); }
    private static String encode(byte[] value) { return Base64.encodeToString(value, flags()); }
}
