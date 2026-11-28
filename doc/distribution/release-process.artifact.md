# Release Process

Status: Active

Date: 2026-08-22

## Context

The RefineID Android app is distributed through the Google Play Store and as a
direct download (APK) from the official website. This document outlines the
automated workflows for both paths.

## Automation

### Play Store Distribution
The `com.github.triplet.play` plugin manages the communication with the Google
Play Developer API. It is configured in the `:app` module to:

1. Use a service account for authentication, loaded from the secrets home's `play.properties` (see Configuration).
2. Default to the `internal` test track for new uploads.
3. Upload the externally signed Android App Bundle (AAB) from a fresh artifact directory (`--artifact-dir`).

Run the release script:
```bash
./Scripts/release-play-store.sh
```

Google Play validates the bundle signature against the registered **Play upload
key** (`play`) and re-signs delivered APKs with Google's separate **App Signing
key**.

### Direct Website Distribution
For users who prefer not to use the Play Store or to bypass verification waits,
a Universal APK is provided. This APK contains native libraries for all
supported architectures (`arm64-v8a` and `x86_64`) and is signed outside Gradle
with the **website APK signer** (`website`) after explicit terminal confirmation
and Touch ID approval. The build script produces
`app/build/outputs/apk/release/refineid-${versionName}.${buildNumber}.apk`
(e.g., `refineid-26.8.22.165.apk`).

Run the APK build script:
```bash
./Scripts/build-release-apk.sh
```

## Security and Compliance

Both distribution paths share a mandatory verification sequence:

- **Branch Validation**: Requires the `main` branch.
- **State Validation**: Requires a clean git working directory.
- **Versioning**: Calls `Scripts/stamp-version.sh` to update `versionName` and
  `versionCode` based on the current UTC time.
- **Compliance**: Runs `./gradlew check` to verify:
    - Lint and Detekt style/correctness.
    - Rust Clippy for native core logic.
    - Security constraints (no logging, no cleartext traffic, restricted internet).

## Configuration

The release scripts call `~/.local/bin/refineid-upload-sign` after Gradle
finishes building an unsigned artifact. The signer selects the `play` upload
key for `.aab` bundles and the `website` key for direct `.apk` releases, keeping
the website signer pinned across annual Play upload-key rotations. The Play
publisher plugin reads `~/.signing/refineid/play.properties` for its service
account configuration only; Gradle never reads production signing keys or
passwords.

On the Linux diagnostic builder, `REFINEID_KEYSTORE_PROPERTIES` selects an
explicit builder identity. The properties file contains `storeFile`,
`storePassword`, `keyAlias`, and `keyPassword`. A relative `storeFile`
resolves against the properties file's directory. The local release scripts
unset this variable before building their unsigned input.

See [Android release signing on macOS](hardware-key-signing.md) for the signing
workflow and the release engineering runbook.
