# openWallet Android QA credential provider

Build an Android 14+ debug APK with JDK 17 or newer, Android SDK 36, and Gradle 8.13.

```text
gradle assembleDebug
adb -d install build/outputs/apk/debug/openWallet-android-qa-debug.apk
```

This provider is for the disposable `android-test@example.test` account at
`https://localhost:48173`. It accepts requests from release Chrome after
checking its package, signing certificate, and exact origin. It supports one
device-bound ES256 passkey and requires Android screen-lock or biometric
verification for registration and for every assertion. The signing key lives
in Android Keystore. App-private preferences contain only public credential
metadata. The APK declares the Android Credential Manager passkey capability.
It has no AutofillService, AccessibilityService, or network permission.

Enable the provider on a test phone before using it. Samsung can present the
system's preferred-provider warning when enabling it. Chrome must route
passkey requests to Android Credential Manager. A disposable relying party
must issue and verify fresh challenges with the exact origin and RP ID
`localhost`. A local acceptance harness can read only the debug APK's
credential metadata to confirm that openWallet created the key returned to the
relying party. An openPass login can then check and link that wallet match
through the test adapter. A production wallet enrollment and lookup transport
would need its own implementation and qualification.

Restore the phone's previous provider preferences after the test. Uninstall
the debug APK when finished with the test credential to remove the key and
its metadata.

[Android Credential Manager provider integration](https://developer.android.com/identity/sign-in/credential-provider)
