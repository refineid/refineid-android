# ADR 0037: Smart-card release signing and artifact naming

Status: Superseded by [Android release signing on macOS](../distribution/hardware-key-signing.md).

Date: 2026-08-22

## Superseded note

The smart-card PKCS#11 signing mechanism recorded below was an early proposal
and is no longer used. In practice, Gradle's `release` signing configuration
signed local release APKs (`app-release.apk`) with the registered RSA 4096
upload key (`52:61:4E:45:...`, previously `upload-2026-11.keystore`), and the
PKCS#11 fallback ran only when Gradle had no release signing configuration.

Current release signing separates Gradle from production keys completely and
distinguishes three production signing roles plus two non-production ones:

1. **Google Play App Signing key**: Held exclusively by Google Play in cloud
   HSMs (`3E:AA:C5:BB:…:31:EF:4F`); signs APKs installed from Google Play and
   does not change when the upload key rotates.
2. **Google Play Upload key (`play`)**: RSA 4096 key stored behind macOS
   Secure Enclave Touch ID (`~/.signing/refineid/touchid/play`); signs `.aab`
   bundles uploaded to Google Play and rotates annually (first target:
   November 2027).
3. **Website / direct-download APK signer (`website`)**: Tracked under its
   own selector (`~/.signing/refineid/touchid/website`) with a dedicated fresh
   Touch ID–sealed RSA 4096 key (`73:2F:B7:12:…:0C:B9:66`), kept separate from
   the Google Play upload key (`52:61:4E:45:…`) because website APKs are for
   beta/direct sideload distribution rather than Google Play production
   uploads. Pinned across annual Play upload-key rotations.
4. **Linux diagnostic builder key** (`REFINEID_KEYSTORE_PROPERTIES`) and
   **local Android SDK debug key**: Non-production identities used for BoB
   diagnostic snapshots and local debug/test builds without Touch ID prompts.

Deterministic release APK naming (`refineid-${versionName}.${buildNumber}.apk`)
is retained.

## Historical Context (2026-08-22)

Release distributions require cryptographic authenticity. Traditional Android
signing workflows rely on file-based Java KeyStore (`.jks` / `.keystore`) files
persisted on developer workstations or in CI secrets. For an identity and
security product, storing release private keys on disk introduces unnecessary
credential exposure risks.

Finnish identity cards (FINEID) contain hardware-isolated private keys for
authentication (PIN 1) and qualified electronic signatures (PIN 2, NIST P-384 /
ECDSA). Physical cards enforce on-token signing and short-lived in-memory PIN
collection. Furthermore, Google Play App Signing allows separating the developer
Upload Key from the permanent App Signing Key held in cloud HSMs, enabling
hardware keys to serve as release credentials without update discontinuity when
physical cards reach their 5-year expiration cycle.

## Historical Decision (Superseded)

1. **Hardware-Bound Release Signing**:
   When no upload-key credentials were available in Gradle, release artifacts
   were designed to be signed using the developer's identity card PIN 2
   (qualified signature) key through a local PKCS#11 bridge
   (`/usr/local/lib/librefineid_pkcs11_sign.dylib`) and JDK's `SunPKCS11`
   provider.

2. **Native Certificate Export**:
   Public certificate material was to be inspected and exported from the smart
   card via CryptoTokenKit or PKCS#11.

3. **Deterministic Release Naming**:
   `Scripts/build-release-apk.sh` derives the canonical package name from the
   stamped release pair in `version.properties`:
   `refineid-${versionName}.${buildNumber}.apk` (e.g. `refineid-26.8.22.1650.apk`).

4. **Automated Verification**:
   The script invoked `apksigner sign` and immediately validated the resulting
   package using `apksigner verify`.
