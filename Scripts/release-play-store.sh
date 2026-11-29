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
  mask=${4:-022}
  if [ -L "${path}" ]; then
    echo "Error: Refusing symlink at ${path}" >&2
    exit 1
  fi
  if [ "${kind}" = "dir" ]; then
    [ -d "${path}" ] || { echo "Error: Expected directory at ${path}." >&2; exit 1; }
  elif [ "${kind}" = "exec" ]; then
    if [ ! -f "${path}" ] || [ ! -x "${path}" ]; then
        echo "Error: Touch ID signer not found or not executable at ${path}." >&2
        exit 1
    fi
  else
    [ -f "${path}" ] || { echo "Error: Required file not found at ${path}." >&2; exit 1; }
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
  if [ $(( 0${node_mode} & mask )) -ne 0 ]; then
    echo "Error: Overly permissive mode ${node_mode} on ${path}." >&2
    exit 1
  fi
  if [ "${kind}" = "file" ]; then
    nlinks=$(/usr/bin/stat -f '%l' "${path}" 2>/dev/null || stat -c '%h' "${path}")
    if [ "${nlinks}" != "1" ]; then
      echo "Error: Refusing hard-linked credential file ${path} (nlink=${nlinks})." >&2
      exit 1
    fi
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
verify_trusted_node "${REAL_HOME}" dir "${my_uid}" 022
verify_trusted_node "${REAL_HOME}/.local" dir "${my_uid}" 022
verify_trusted_node "${REAL_HOME}/.local/bin" dir "${my_uid}" 022
verify_trusted_node "${signer}" exec "${my_uid}" 022

verify_trusted_node "${REAL_HOME}/.signing" dir "${my_uid}" 077
verify_trusted_node "${REAL_HOME}/.signing/refineid" dir "${my_uid}" 077
play_props="${REAL_HOME}/.signing/refineid/play.properties"
verify_trusted_node "${play_props}" file "${my_uid}" 077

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

echo "Building unsigned release bundle..."
./gradlew --no-daemon :app:bundleRelease

bundle_dir="app/build/outputs/bundle/release"
verify_rel_chain_no_symlink "app" "app/build" "app/build/outputs" "app/build/outputs/bundle" "${bundle_dir}"
if [ ! -d "${bundle_dir}" ]; then
  echo "Error: Expected release bundle directory at ${bundle_dir}." >&2
  exit 1
fi
signed_dir=$(/usr/bin/mktemp -d "${bundle_dir}/signed.XXXXXXXX")
trap '/bin/rm -rf "${signed_dir}"' EXIT
./Scripts/sign-release-bundle.sh "${bundle_dir}/app-release.aab" "${signed_dir}/app-release.aab"

echo "Publishing signed release bundle to Play Store internal track..."
./gradlew --no-daemon publishReleaseBundle --track internal --artifact-dir "${signed_dir}"

echo "Release process completed successfully."
