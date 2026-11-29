#!/usr/bin/env -S -i PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin /bin/sh
# shellcheck shell=sh
# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.

set +x
set -eu
unset BASH_ENV ENV SHELLOPTS BASHOPTS PS4 CDPATH PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE \
  DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_FRAMEWORK_PATH DYLD_FALLBACK_LIBRARY_PATH \
  JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS \
  REFINEID_KEYSTORE_PROPERTIES REFINEID_ANDROID_TOUCHID_STORE || true

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

resolve_real_home_and_user() {
  if [ -x /usr/bin/uname ]; then
    uname_s=$(/usr/bin/uname -s)
  else
    uname_s=$(/bin/uname -s)
  fi
  real_h=""
  user_name=""
  if [ "${uname_s}" = "Darwin" ]; then
    user_name=$(/usr/bin/id -un)
    real_h=$(/usr/bin/dscl . -read "/Users/${user_name}" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '/^NFSHomeDirectory:/ {print $2; exit}')
  elif command -v getent >/dev/null 2>&1; then
    user_name=$(id -un)
    real_h=$(getent passwd "${user_name}" | cut -d: -f6)
  fi
  case "${real_h}" in
    /*) ;;
    *)
      echo "Error: Could not resolve trusted home directory." >&2
      exit 1
      ;;
  esac
  if [ -L "${real_h}" ] || [ ! -d "${real_h}" ]; then
    echo "Error: Trusted home directory is missing or a symlink: ${real_h}" >&2
    exit 1
  fi
  REAL_HOME="${real_h}"
  REAL_USER="${user_name}"
}

verify_trusted_node() {
  path=$1
  kind=$2
  expected_uid=$3
  if [ -L "${path}" ]; then
    echo "Error: Refusing symlink in signer install path: ${path}" >&2
    exit 1
  fi
  if [ "${kind}" = "dir" ]; then
    [ -d "${path}" ] || { echo "Error: Expected directory at ${path}." >&2; exit 1; }
  else
    if [ ! -f "${path}" ] || [ ! -x "${path}" ]; then
        echo "Error: Touch ID signer not found or not executable at ${path}." >&2
        exit 1
    fi
  fi
  node_uid=$(/usr/bin/stat -f '%u' "${path}" 2>/dev/null || stat -c '%u' "${path}")
  node_mode=$(/usr/bin/stat -f '%Lp' "${path}" 2>/dev/null || stat -c '%a' "${path}")
  if [ "${node_uid}" != "${expected_uid}" ]; then
    echo "Error: Untrusted owner uid ${node_uid} on ${path}." >&2
    exit 1
  fi
  case "${node_mode}" in
    ""|*[!0-7]*)
      echo "Error: Unexpected permissions '${node_mode}' on ${path}." >&2
      exit 1
      ;;
  esac
  if [ $(( 0${node_mode} & 022 )) -ne 0 ]; then
    echo "Error: Overly permissive mode ${node_mode} on ${path}." >&2
    exit 1
  fi
}

verify_rel_chain_no_symlink() {
  for comp in "$@"; do
    if [ -L "${comp}" ]; then
      echo "Error: Refusing symlinked build path component: ${comp}" >&2
      exit 1
    fi
    if [ -e "${comp}" ] && [ ! -d "${comp}" ]; then
      echo "Error: Expected directory at build path component: ${comp}" >&2
      exit 1
    fi
  done
}

CDPATH='' cd -P -- "$(/usr/bin/dirname -- "$0")/.."

resolve_real_home_and_user
my_uid=$(/usr/bin/id -u)
if [ -n "${HOME:-}" ] && [ "${HOME%/}" != "${REAL_HOME%/}" ]; then
  echo "Error: Caller HOME (${HOME}) does not match real home (${REAL_HOME})." >&2
  exit 1
fi
export HOME="${REAL_HOME}"
export USER="${REAL_USER}"
export LOGNAME="${REAL_USER}"
export LANG="en_US.UTF-8"
export LC_ALL="en_US.UTF-8"

signer="${REAL_HOME}/.local/bin/refineid-upload-sign"
verify_trusted_node "${REAL_HOME}" dir "${my_uid}"
verify_trusted_node "${REAL_HOME}/.local" dir "${my_uid}"
verify_trusted_node "${REAL_HOME}/.local/bin" dir "${my_uid}"
verify_trusted_node "${signer}" file "${my_uid}"

# Ensure the current branch is main and clean BEFORE sourcing repo scripts.
branch=$(git rev-parse --abbrev-ref HEAD)
if [ "${branch}" != "main" ]; then
  echo "Error: Release must be performed from the 'main' branch." >&2
  exit 1
fi

# Prevent uncommitted changes from being released accidentally.
if [ -n "$(git status --porcelain)" ]; then
  echo "Error: Working directory is not clean. Commit or stash changes first." >&2
  exit 1
fi

# shellcheck source=Scripts/gradle-environment.sh
. Scripts/gradle-environment.sh

echo "Stamping version..."
./Scripts/stamp-version.sh

echo "Running compliance checks..."
./gradlew --no-daemon check

version_name_count=$(/usr/bin/grep -c '^versionName=' version.properties || true)
build_number_count=$(/usr/bin/grep -c '^buildNumber=' version.properties || true)
if [ "${version_name_count}" -ne 1 ] || [ "${build_number_count}" -ne 1 ]; then
  echo "Error: version.properties must define exactly one versionName and one buildNumber line." >&2
  exit 1
fi
version_name=$(/usr/bin/grep '^versionName=' version.properties | /usr/bin/cut -d= -f2- | /usr/bin/tr -d '\r')
build_number=$(/usr/bin/grep '^buildNumber=' version.properties | /usr/bin/cut -d= -f2- | /usr/bin/tr -d '\r')
case "${version_name}" in
  ""|*..*)
    echo "Error: Unexpected versionName '${version_name}' in version.properties." >&2
    exit 1
    ;;
esac
if ! printf '%s\n' "${version_name}" | /usr/bin/grep -Eq '^[0-9A-Za-z._-]+$'; then
  echo "Error: Unexpected versionName '${version_name}' in version.properties." >&2
  exit 1
fi
if ! printf '%s\n' "${build_number}" | /usr/bin/grep -Eq '^[0-9]+$'; then
  echo "Error: Unexpected buildNumber '${build_number}' in version.properties." >&2
  exit 1
fi

apk_dir="app/build/outputs/apk/release"
release_apk="${apk_dir}/refineid-${version_name}.${build_number}.apk"
verify_rel_chain_no_symlink "app" "app/build" "app/build/outputs" "app/build/outputs/apk" "${apk_dir}"

/bin/rm -f "${apk_dir}/app-release-unsigned.apk" "${apk_dir}/app-release.apk"
echo "Building unsigned production APK for website distribution..."
./gradlew --no-daemon :app:assembleRelease

verify_rel_chain_no_symlink "app" "app/build" "app/build/outputs" "app/build/outputs/apk" "${apk_dir}"
if [ -e "${apk_dir}/app-release.apk" ] || [ -L "${apk_dir}/app-release.apk" ]; then
  echo "Error: Unexpected signed Gradle release APK found at ${apk_dir}/app-release.apk." >&2
  exit 1
fi
if [ ! -d "${apk_dir}" ]; then
  echo "Error: Expected release APK directory at ${apk_dir}." >&2
  exit 1
fi

# Remove any prior output with the same version stamp so cancellation or
# failure during signing can never leave a stale APK looking successful.
/bin/rm -f "${release_apk}"

signed_dir=$(/usr/bin/mktemp -d "${apk_dir}/signed.XXXXXXXX")
trap '/bin/rm -rf "${signed_dir}"' EXIT
/usr/bin/env -i \
  "HOME=${REAL_HOME}" \
  "PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin" \
  "LANG=en_US.UTF-8" \
  "LC_ALL=en_US.UTF-8" \
  "USER=${REAL_USER}" \
  "LOGNAME=${REAL_USER}" \
  "TERM=${TERM:-}" \
  "${signer}" -- "${apk_dir}/app-release-unsigned.apk" "${signed_dir}/release.apk"
/bin/ln "${signed_dir}/release.apk" "${release_apk}"
/bin/rm -f "${signed_dir}/release.apk"

echo "Release APK generated successfully."
echo "Location: ${release_apk}"
