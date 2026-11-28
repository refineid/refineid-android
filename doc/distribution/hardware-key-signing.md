# Android release signing on macOS

Gradle builds never read production signing keys or passwords. Routine debug
and test builds sign with the Android SDK debug key without prompting for Touch
ID, and local release builds produce unsigned artifacts
(`app-release-unsigned.apk` and unsigned `app-release.aab`).

Maintainer release signing runs outside Gradle through the installed
`~/.local/bin/refineid-upload-sign` helper (installed from `refineid-release`).
The helper holds encrypted release key bundles in
`~/.signing/refineid/touchid/` protected by a macOS Secure Enclave `age`
identity (`age-plugin-se`, `--access-control current-biometry`, no passcode
fallback). Before decrypting, the helper stages the unsigned input bytes,
displays the target role, expected certificate SHA-256, package, version, size,
and exact input SHA-256 on the terminal, requires explicit approval plus Touch
ID, signs those exact staged bytes, verifies the signature and certificate, and
only then publishes to a fresh, distinct output path.

## Signing roles

- **Google Play App Signing key**: Held exclusively by Google Play; signs APKs
  delivered to Play Store users and never changes when the upload key rotates.
- **Play Upload key (`play`)**: Signs `.aab` bundles for Google Play. Rotated
  annually (first target: November 2027).
- **Website / direct APK signer (`website`)**: Signs direct-distribution / beta
  `.apk` builds produced by `Scripts/build-release-apk.sh`. Uses a dedicated
  Touch ID–sealed RSA 4096 key (`73:2F:B7:12:…:0C:B9:66`) separate from the
  Google Play upload key (`52:61:4E:45:…`) and stays pinned across annual Play
  upload-key rotations.
- **Linux diagnostic builder key**: Supplied on automated Linux builder hosts
  via `REFINEID_KEYSTORE_PROPERTIES`; distinct from production keys and unset
  by local release scripts.

## Standalone bundle signing

```sh
Scripts/gradle.sh :app:bundleRelease
Scripts/sign-release-bundle.sh
```

The default output is `app/build/outputs/bundle/release/app-release-signed.aab`
(the output path must not already exist; pass a fresh path as the second
argument when re-signing). For an internal-track Play release,
`Scripts/release-play-store.sh` builds, signs into a fresh temporary directory,
and publishes with `--artifact-dir`. For a direct-distribution APK,
`Scripts/build-release-apk.sh` builds `app-release-unsigned.apk` and signs it
with the `website` key.

See the [release engineering runbook](https://github.com/refineid/refineid-release/blob/main/releng/android-release-secrets.md)
for Secure Enclave setup, offline recovery backups, and voluntary annual Play
upload-key rotation.
