#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
#
# Bootstrap a macOS development environment for refineid-android using
# Homebrew: JDK, Android SDK command-line tools, the SDK platform and NDK
# pinned by the Gradle build, rustup with the Android cross-compilation
# targets, cargo-ndk, and ShellCheck. Idempotent; safe to re-run.

set -euo pipefail
cd "$(dirname "$0")/.."

sdk_root="${ANDROID_SDK_ROOT:-${HOME}/Library/Android/sdk}"
rust_android_targets=(aarch64-linux-android x86_64-linux-android)
# The JDK the Gradle daemon requires, as updateDaemonJvm recorded it.
jdk_version=$(sed -n 's/^toolchainVersion=//p' gradle/gradle-daemon-jvm.properties)
if [[ -z "${jdk_version}" ]]; then
  echo "Error: could not read toolchainVersion from gradle/gradle-daemon-jvm.properties." >&2
  exit 1
fi
brew_formulas=("openjdk@${jdk_version}" rustup shellcheck)
brew_casks=(android-commandlinetools android-platform-tools)

if [[ "$(uname)" != "Darwin" ]]; then
  echo "Error: this script bootstraps macOS only." >&2
  exit 1
fi

if ! command -v brew >/dev/null; then
  echo "Error: Homebrew is required; see https://brew.sh" >&2
  exit 1
fi

# The Homebrew rust formula cannot install Android cross-compilation targets
# and shadows the rustup-managed toolchain on PATH.
if brew list --formula rust >/dev/null 2>&1; then
  echo "Error: the Homebrew 'rust' formula conflicts with rustup." >&2
  echo "Remove it first: brew uninstall rust" >&2
  exit 1
fi

# The Gradle build and CI workflow are the single source of truth for pinned versions.
ndk_version=$(sed -n 's/^ *ndkVersion = "\(.*\)"$/\1/p' app/build.gradle.kts)
platform_api=$(sed -n 's/^val currentAndroidApi = \([0-9]*\)$/\1/p' app/build.gradle.kts)
platform_minor=$(sed -n 's/^val currentAndroidApiMinor = \([0-9]*\)$/\1/p' app/build.gradle.kts)
cargo_ndk_version=$(sed -n 's/^ *tool: cargo-ndk@\([0-9][0-9.]*\)$/\1/p' .github/workflows/check.yml)
if [[ -z "${ndk_version}" || -z "${platform_api}" || -z "${cargo_ndk_version}" ]]; then
  echo "Error: could not read pinned NDK, Android API, or cargo-ndk version." >&2
  exit 1
fi
platform_spec="${platform_api}"
if [[ -n "${platform_minor}" ]]; then
  platform_spec="${platform_api}.${platform_minor}"
fi

for formula in "${brew_formulas[@]}"; do
  brew list --formula "${formula}" >/dev/null 2>&1 || brew install "${formula}"
done
for cask in "${brew_casks[@]}"; do
  brew list --cask "${cask}" >/dev/null 2>&1 || brew install --cask "${cask}"
done

JAVA_HOME="$(brew --prefix "openjdk@${jdk_version}")/libexec/openjdk.jdk/Contents/Home"
export JAVA_HOME

if command -v sdkmanager >/dev/null; then
  sdkmanager=$(command -v sdkmanager)
else
  sdkmanager="$(brew --prefix)/share/android-commandlinetools/cmdline-tools/latest/bin/sdkmanager"
fi

echo "Accepting Android SDK licenses..."
"${sdkmanager}" --sdk_root="${sdk_root}" --licenses < <(yes) >/dev/null

echo "Installing SDK platform ${platform_spec} and NDK ${ndk_version}..."
# Since the Android 16 minor-release scheme the platform package may carry an
# explicit minor version, so fall back to the ".0" name when no minor is pinned.
if [[ -n "${platform_minor}" ]]; then
  "${sdkmanager}" --sdk_root="${sdk_root}" "platforms;android-${platform_spec}"
else
  "${sdkmanager}" --sdk_root="${sdk_root}" "platforms;android-${platform_api}" ||
    "${sdkmanager}" --sdk_root="${sdk_root}" "platforms;android-${platform_api}.0"
fi
"${sdkmanager}" --sdk_root="${sdk_root}" "ndk;${ndk_version}"

if [[ ! -f local.properties ]]; then
  printf 'sdk.dir=%s\n' "${sdk_root}" > local.properties
  echo "Wrote local.properties with sdk.dir=${sdk_root}"
fi

# Homebrew's rustup is keg-only; neither it nor its cargo and rustc
# proxies are linked into the default Homebrew bin directory, so the
# PATH must carry the keg before the first rustup invocation.
rustup_bin="$(brew --prefix rustup)/bin"
export PATH="${rustup_bin}:${HOME}/.cargo/bin:${PATH}"

if ! rustup show active-toolchain >/dev/null 2>&1; then
  rustup toolchain install stable
  rustup default stable
fi
rustup target add "${rust_android_targets[@]}"

if [[ "$(cargo ndk --version 2>/dev/null || true)" != "cargo-ndk ${cargo_ndk_version}" ]]; then
  cargo install --locked --version "${cargo_ndk_version}" cargo-ndk
fi

Scripts/install-hooks.sh

cat <<EOF

Bootstrap complete. Build with: Scripts/gradle.sh assembleDebug
(it selects JDK ${jdk_version} and the rustup toolchain; local.properties names the SDK).
EOF
