#!/bin/bash
# [INPUT]: Requires an operator-approved Developer ID Application identity, its expected Team ID, and an arm64 L06 engine freeze.
# [OUTPUT]: Copies the verified Developer ID signed app and DMG to a new output directory.
# [POS]: Runs L06 staging and the locked Tauri build. Pack trust roots enter through the engine freeze. Notarization, release review, and publication require separate operator authorization.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

set +x
set -euo pipefail

fail() {
    printf 'build_signed_macos: %s\n' "$1" >&2
    exit 1
}

[[ $# -eq 4 ]] || fail 'usage: scripts/release/build_signed_macos.sh <approved-developer-id-application-identity> <expected-team-id> <frozen-engine-directory> <new-output-directory>'

signing_identity=$1
expected_team_id=$2
[[ "$expected_team_id" =~ ^[A-Z0-9]{10}$ ]] || fail 'supply the expected 10-character Apple Team ID'
[[ "$signing_identity" == "Developer ID Application: "?*" ($expected_team_id)" && \
   "$signing_identity" != *[[:cntrl:]]* ]] || fail 'supply the full approved Developer ID Application identity for the expected Team ID'
[[ $(/usr/bin/uname -s 2>/dev/null) == Darwin && $(/usr/bin/uname -m 2>/dev/null) == arm64 ]] || \
    fail 'requires native Apple Silicon macOS'

if ! /usr/bin/security find-identity -v -p codesigning 2>/dev/null | \
    L20_APPROVED_IDENTITY="$signing_identity" /usr/bin/awk '
        /\) [[:xdigit:]]+ "/ {
            sub(/^[^)]*\) [[:xdigit:]]+ "/, "")
            sub(/"$/, "")
            if ($0 == ENVIRON["L20_APPROVED_IDENTITY"]) found = 1
        }
        END { exit !found }
    '; then
    fail 'the approved Developer ID Application identity is unavailable in the keychain'
fi

[[ -n "$3" && -d "$3" ]] || fail 'supply a prepared arm64 PyInstaller one-directory engine'
[[ -n "$4" ]] || fail 'supply a new output directory'

repo_root=$(CDPATH= cd -- "$(/usr/bin/dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P) 2>/dev/null || \
    fail 'cannot resolve the checkout directory'
output_parent=$(CDPATH= cd -- "$(/usr/bin/dirname -- "$4")" && pwd -P) 2>/dev/null || \
    fail 'the output parent directory must exist'
output_dir="${output_parent%/}/$(/usr/bin/basename -- "$4")"
[[ ! -e "$output_dir" && ! -L "$output_dir" ]] || fail 'the output directory already exists'

unset APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD APPLE_SIGNING_IDENTITY
unset APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID APPLE_API_ISSUER APPLE_API_KEY APPLE_API_KEY_PATH
unset TAURI_SIGNING_PRIVATE_KEY TAURI_SIGNING_PRIVATE_KEY_PASSWORD DRISHTI_INTEL_TRUST_FILE
unset DRISHTI_INTEL_TRUST_SHA256

lock_dir="$repo_root/frontend/src-tauri/.l20-build-lock"
/bin/mkdir -- "$lock_dir" >/dev/null 2>&1 || fail 'cannot reserve the checkout for L20 staging'
scratch=
cleanup() {
    if [[ -n "$scratch" ]]; then
        /bin/rm -rf -- "$scratch" >/dev/null 2>&1 || true
    fi
    /bin/rmdir -- "$lock_dir" >/dev/null 2>&1 || true
}
trap cleanup EXIT
scratch=$(/usr/bin/mktemp -d /tmp/drishtinet-l20.XXXXXXXX 2>/dev/null) || fail 'cannot create a temporary build directory'

/bin/bash "$repo_root/scripts/sidecar/stage-sidecar.sh" "$3" >/dev/null 2>&1 || \
    fail 'L06 staging failed; check the prepared arm64 engine and Rust toolchain'

requirement_identity=${signing_identity//\\/\\\\}
requirement_identity=${requirement_identity//\"/\\\"}
signing_requirement="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"$expected_team_id\" and certificate leaf[subject.CN] = \"$requirement_identity\""

# Tauri adds these Mach-O files as resources, so sign them before it seals the app bundle.
runtime_dir="$repo_root/frontend/src-tauri/binaries/runtime"
/usr/bin/find "$runtime_dir" -type f -print0 > "$scratch/runtime-files" 2>/dev/null || \
    fail 'cannot enumerate the staged engine files'
while IFS= read -r -d '' runtime_file; do
    file_type=$(/usr/bin/file -b "$runtime_file" 2>/dev/null) || fail 'cannot identify a staged engine file'
    [[ "$file_type" == 'Mach-O '* ]] || continue
    /usr/bin/lipo "$runtime_file" -verify_arch arm64 >/dev/null 2>&1 || \
        fail 'a staged engine binary is missing its arm64 slice'
    /usr/bin/codesign --force --timestamp --options runtime --sign "$signing_identity" "$runtime_file" >/dev/null 2>&1 || \
        fail 'engine signing failed; check the approved keychain identity and timestamp service access'
    /usr/bin/codesign --verify --strict -R "=$signing_requirement" "$runtime_file" >/dev/null 2>&1 || \
        fail 'a staged engine signature does not meet the approved signing requirement'
done < "$scratch/runtime-files"

cd -- "$repo_root/frontend" 2>/dev/null || fail 'cannot enter the frontend build directory'
npm ci --include=dev --prefer-offline --no-audit --no-fund >/dev/null 2>&1 || \
    fail 'locked frontend dependency installation failed'

target=aarch64-apple-darwin
CI=true APPLE_SIGNING_IDENTITY="$signing_identity" CARGO_TARGET_DIR="$scratch/tauri-target" \
    cargo tauri build --target "$target" --bundles app,dmg --ci -- --locked >/dev/null 2>&1 || \
    fail 'locked Tauri build or signing failed'

bundle_dir="$scratch/tauri-target/$target/release/bundle"
app_name=DrishtiNet.app
app_path="$bundle_dir/macos/$app_name"
shopt -s nullglob
dmg_files=("$bundle_dir"/dmg/DrishtiNet_*_aarch64.dmg)
[[ -d "$app_path" && ${#dmg_files[@]} -eq 1 && -f "${dmg_files[0]}" ]] || \
    fail 'Tauri did not produce the expected app and a single arm64 DMG'
dmg_path=${dmg_files[0]}
dmg_name=${dmg_path##*/}

/usr/bin/codesign --verify --deep --strict "$app_path" >/dev/null 2>&1 && \
    /usr/bin/codesign --verify --strict -R "=$signing_requirement" "$app_path" >/dev/null 2>&1 || \
    fail 'app signature does not meet the approved signing requirement'
/usr/bin/codesign --force --timestamp --sign "$signing_identity" "$dmg_path" >/dev/null 2>&1 || \
    fail 'DMG signing failed; check the approved identity and timestamp access'
/usr/bin/codesign --verify --strict -R "=$signing_requirement" "$dmg_path" >/dev/null 2>&1 || \
    fail 'DMG signature does not meet the approved signing requirement'

/bin/mkdir -- "$output_dir" >/dev/null 2>&1 || fail 'cannot create a fresh output directory'
/usr/bin/ditto "$app_path" "$output_dir/$app_name" >/dev/null 2>&1 || \
    fail 'cannot copy the signed app; use a fresh output directory for a retry'
/bin/cp -p -- "$dmg_path" "$output_dir/$dmg_name" >/dev/null 2>&1 || \
    fail 'cannot copy the signed DMG; use a fresh output directory for a retry'

printf 'Signed app %s\nSigned DMG %s\n' "$output_dir/$app_name" "$output_dir/$dmg_name"
