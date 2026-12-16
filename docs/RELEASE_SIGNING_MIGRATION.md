# Android Release Signing Key Rotation & Migration Plan

## Exposed Credentials Assessment

Commit history on `master` previously tracked:
- `devchat-release.jks`
- `DevChat-Android-Signed.apk` (`SHA-256: 78a19ae96db774e0c24b3ddeb1ec471e7fea878f36699583555f1bbee9dc3d99`, `CN=unknown, OU=unknown, O=unknown, L=unknown, ST=unknown, C=91`)
- `DevChat-Android-Signed.apk.idsig`

Because `devchat-release.jks` was committed to Git history, anyone who cloned or fetched the repository could extract the private signing key.

## Why APK v3 Key-Rotation Lineage Is Not Recommended Here

Android's APK Signature Scheme v3 supports `apksigner rotate` proof-of-rotation lineage from an old signing certificate to a new certificate. However, **because the old key (`78a19ae9...`) itself was publicly exposed**, continuing to trust a lineage anchored by the compromised certificate allows an attacker holding `devchat-release.jks` to issue an alternative rotation lineage from the old key unless an updated client already pinned the new key.

Therefore, **clean key replacement + clean install migration** is the secure path:

1. **New release certificate** (stored exclusively outside Git, referenced by gitignored `keystore.properties` or CI secrets `DEVCHAT_ANDROID_KEYSTORE`, `DEVCHAT_ANDROID_STORE_PASSWORD`, `DEVCHAT_ANDROID_KEY_ALIAS`, `DEVCHAT_ANDROID_KEY_PASSWORD`):
   - Subject: `CN=DevChat, OU=DevChat, O=DevChat, C=IN`
   - Public SHA-256 fingerprint: `fa2f38e1198368ddad516d6ae2e12f3421840768141f6da64669e3a065dc46d4`
2. **Existing-user migration plan** (for anyone still running the old `78a19ae9...` APK):
   - Export an encrypted identity/room backup from **Settings -> Backup & Recovery** (or note your recovery file).
   - Uninstall the old `com.devchat.android` APK signed by the compromised certificate.
   - Install the newly signed `app-arm64-release.apk` or `app-universal-release.apk` (verify SHA-256 `fa2f38e1198368ddad516d6ae2e12f3421840768141f6da64669e3a065dc46d4`).
   - Restore your encrypted backup inside DevChat.

## Repository Cleanup Status

- `.gitignore` excludes `*.jks`, `*.keystore`, `*.p12`, `keystore.properties`, `signing.properties`, `local.properties`, `signing-credentials*`, `*.idsig`, `*.apk`, and `*.aab` in both Windows and Android repositories.
- `git rm --cached` removes `devchat-release.jks`, `DevChat-Android-Signed.apk`, and `DevChat-Android-Signed.apk.idsig` from active tracking on `fix/review-findings`.
- **Git history purge (`git filter-repo`) + remote force-push** still requires repository owner authorization outside automated edits.
