#!/bin/bash
# [INPUT]: Requires a dedicated arm64 Python builder, the packaging/engine recipe, locked frontend and Rust sources, and the macOS bundle inventory tool.
# [OUTPUT]: Writes the internal app, DMG, checksums, bundle inventory and private freezer evidence with the original PYZ path.
# [POS]: Installs locked frontend dependencies without lifecycle scripts, then freezes and stages the engine and verifies the packaged sidecar layout.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

set -euo pipefail

unset APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD APPLE_ID APPLE_PASSWORD APPLE_TEAM_ID
unset APPLE_API_ISSUER APPLE_API_KEY APPLE_API_KEY_PATH APPLE_SIGNING_IDENTITY

fail() {
    printf 'build-internal: %s\n' "$1" >&2
    exit 1
}

retain_freezer_evidence() {
    local build_dir="$1" evidence_dir="$2" engine="$3" installer_sha256="$4" engine_digest
    [[ -f "$build_dir/PYZ-00.pyz" && ! -L "$build_dir/PYZ-00.pyz" && -s "$build_dir/PYZ-00.pyz" &&
       -f "$build_dir/PYZ-00.toc" && ! -L "$build_dir/PYZ-00.toc" && -s "$build_dir/PYZ-00.toc" ]] ||
        fail 'the freezer did not produce both regular PYZ provenance records'
    engine_digest=$(shasum -a 256 < "$engine")
    (
        umask 077
        mkdir -m 700 -- "$evidence_dir"
        /usr/bin/install -m 600 "$build_dir/PYZ-00.pyz" "$build_dir/PYZ-00.toc" "$evidence_dir"
        cd -- "$evidence_dir"
        printf '%s\n' "$build_dir/PYZ-00.pyz" > PYZ-ORIGIN.txt
        shasum -a 256 PYZ-00.pyz PYZ-00.toc PYZ-ORIGIN.txt > SHA256.txt
        printf 'installer_sha256=%s\nengine_sha256=%s\n' "$installer_sha256" "${engine_digest%% *}" > CANDIDATE.txt
    )
}

[[ $# -eq 2 && -n "$1" && -n "$2" ]] || \
    fail 'usage: scripts/installer/build-internal.sh <builder-venv/bin/python> <new-output-directory>'
[[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || fail 'requires native Apple Silicon macOS'

repo_root=$(CDPATH= cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P) || \
    fail 'cannot resolve the checkout directory'
builder_dir=$(CDPATH= cd -P -- "$(dirname -- "$1")" && pwd -P) || fail 'cannot resolve the Python builder directory'
python_builder="$builder_dir/$(basename -- "$1")"
[[ -f "$python_builder" && -x "$python_builder" ]] || fail 'supply an executable Python from the dedicated builder venv'

output_parent=$(CDPATH= cd -P -- "$(dirname -- "$2")" && pwd -P) || fail 'the output parent directory must exist'
output_dir="${output_parent%/}/$(basename -- "$2")"
case "$output_dir/" in
    "$repo_root/"*) fail 'the output directory must be outside the checkout' ;;
esac
[[ ! -e "$output_dir" && ! -L "$output_dir" ]] || fail 'the output directory already exists'

"$python_builder" -I -B -c '
import platform
import sys

if sys.prefix == sys.base_prefix or platform.python_implementation() != "CPython" or sys.version_info[:3] != (3, 12, 13):
    raise SystemExit("Use a dedicated CPython 3.12.13 virtual environment for the L06 recipe.")
if sys.platform != "darwin" or platform.machine() != "arm64":
    raise SystemExit("The Python builder must run natively on Apple Silicon macOS.")
'

scratch=$(mktemp -d /tmp/drishtinet-l09.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
scratch=$(cd -- "$scratch" && pwd -P)

target=aarch64-apple-darwin
(
    cd -- "$repo_root/frontend"
    npm ci --include=dev --prefer-offline --ignore-scripts --no-audit --no-fund

    cd -- "$repo_root"
    PYINSTALLER_CONFIG_DIR="$scratch/pyinstaller-cache" "$python_builder" -I -B -m PyInstaller \
        --noconfirm --distpath "$scratch/dist" --workpath "$scratch/pyinstaller" \
        packaging/engine/drishtinet_engine.spec
    bash scripts/sidecar/stage-sidecar.sh "$scratch/dist/drishtinet-engine"

    cd -- "$repo_root/frontend"
    CI=true APPLE_SIGNING_IDENTITY=- CARGO_TARGET_DIR="$scratch/tauri-target" \
        cargo tauri build --target "$target" --bundles app,dmg --ci -- --locked
)

bundle_dir="$scratch/tauri-target/$target/release/bundle"
app_name=DrishtiNet.app
app_path="$bundle_dir/macos/$app_name"
shopt -s nullglob
dmg_files=("$bundle_dir"/dmg/DrishtiNet_*_aarch64.dmg)
[[ -d "$app_path" && -f "${dmg_files[0]-}" && ${#dmg_files[@]} -eq 1 ]] || \
    fail 'Tauri did not produce the expected app and a single arm64 DMG'
dmg_path=${dmg_files[0]}
dmg_name="$(basename -- "$dmg_path" .dmg).internal-ad-hoc.dmg"
runtime_dir="$app_path/Contents/Resources/sidecar/runtime"
[[ -x "$app_path/Contents/MacOS/drishtinet-sidecar" && -x "$runtime_dir/drishtinet-engine" &&
   -f "$runtime_dir/_internal/ml_engine/checkpoints/baseline_weights.pt" &&
   -f "$runtime_dir/_internal/test_data/benign_traffic.csv" ]] || \
    fail 'the app bundle is missing the sidecar launcher, engine, checkpoint, or preview fixture'
/usr/bin/codesign --verify --deep --strict "$app_path"

dmg_hash=$(shasum -a 256 < "$dmg_path")
dmg_hash=${dmg_hash%% *}
"$python_builder" -I -B "$repo_root/scripts/release/inventory_macos_bundle.py" \
    "$app_path" --artifact-sha256 "$dmg_hash" > "$scratch/BUNDLE-INVENTORY.json"
retain_freezer_evidence "$scratch/pyinstaller/drishtinet_engine" "$scratch/builder-evidence" \
    "$runtime_dir/drishtinet-engine" "$dmg_hash"

# Reserve the destination with mkdir so concurrent builds cannot replace each other's artifacts.
mkdir -- "$output_dir" || fail 'cannot create a fresh output directory'
ditto "$app_path" "$output_dir/$app_name"
cp -p -- "$dmg_path" "$output_dir/$dmg_name"
(
    cd -- "$output_dir"
    app_hash=$(COPYFILE_DISABLE=1 tar -cf - "$app_name" | shasum -a 256)
    printf '%s  %s (tar stream)\n' "${app_hash%% *}" "$app_name"
    printf '%s  %s\n' "$dmg_hash" "$dmg_name"
) > "$scratch/SHA256.txt"
cp -- "$scratch/BUNDLE-INVENTORY.json" "$output_dir/BUNDLE-INVENTORY.json"
cp -- "$scratch/SHA256.txt" "$output_dir/SHA256.txt"
mkdir -m 700 -- "$output_dir/.builder-evidence"
/usr/bin/install -m 600 "$scratch/builder-evidence/"{PYZ-00.pyz,PYZ-00.toc,PYZ-ORIGIN.txt,SHA256.txt,CANDIDATE.txt} "$output_dir/.builder-evidence"

printf 'L09 INTERNAL AD HOC\nApp: %s\nInstaller: %s\nSHA-256: %s\n' \
    "$output_dir/$app_name" "$output_dir/$dmg_name" "$output_dir/SHA256.txt"
cat -- "$output_dir/SHA256.txt"
