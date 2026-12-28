#!/usr/bin/env bash
# The official installer defaults to latest. Enforce the compiler floor on
# cache hits and fresh installs alike. The verified moon release is advisory.
set -Eeuo pipefail

# Without this, any unguarded command aborts the job with a bare "exit code 1"
# and no clue which line died. `set -E` propagates the trap into functions and
# substitutions; BASH_COMMAND names the exact failing command.
trap 'rc=$?; echo "::error title=install-toolchain::exited ${rc} on: ${BASH_COMMAND}"' ERR

die() {
  echo "::error title=install-toolchain::$*"
  exit 1
}

log() {
  echo "[toolchain] $*"
}

cli_base="https://cli.moonbitlang.com"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" ||
  die "cannot resolve the script directory"
repo_root="$(cd "${script_dir}/../.." && pwd)" ||
  die "cannot resolve the repository root from ${script_dir}"
cd "${repo_root}" || die "cannot enter ${repo_root}"

moon_home="${MOON_HOME:-$HOME/.moon}"
moon_bin="${moon_home}/bin"
if [[ -x "${moon_bin}/moon" ]]; then
  log "reusing toolchain found at ${moon_bin}"
else
  # Download the installer to a file instead of piping it into bash: under
  # `set -o pipefail` a failed download and a failed install are otherwise
  # indistinguishable, and the real status is lost.
  installer="$(mktemp)" || die "cannot create a temporary file"
  log "downloading ${cli_base}/install/unix.sh"
  # `$?` inside `if ! cmd` is the status of the negation, i.e. always 0, so the
  # real status has to be captured with `||`.
  curl_rc=0
  curl -fsSL --retry 3 --retry-delay 2 -o "${installer}" "${cli_base}/install/unix.sh" ||
    curl_rc=$?
  if [[ ${curl_rc} -ne 0 ]]; then
    ls -l "${installer}" || true
    die "curl failed with ${curl_rc} while fetching the installer"
  fi
  log "installer is $(wc -c < "${installer}") bytes; installing latest"
  install_rc=0
  bash "${installer}" || install_rc=$?
  if [[ ${install_rc} -ne 0 ]]; then
    die "the installer failed with ${install_rc}"
  fi
  rm -f "${installer}"
fi

# GITHUB_PATH only affects later steps, so put the toolchain on PATH for the
# assertion below as well.
export PATH="${moon_bin}:${PATH}"
if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "${moon_bin}" >> "${GITHUB_PATH}"
fi

if [[ ! -x "${moon_bin}/moon" ]]; then
  log "contents of ${moon_bin}:"
  ls -la "${moon_bin}" || true
  die "'moon' is still not on PATH after installing"
fi

python3 .github/scripts/check_toolchain.py
