#!/bin/bash
# [INPUT]: Reads a selected app on a mounted volume and independently approved bundle and Team IDs.
# [OUTPUT]: Reports local arm64 and Developer ID verification with separate release evidence requirements.
# [POS]: Runs before installation on a network-isolated macOS host.
# [PROTOCOL]: Update this header on change, then check AGENTS.md

set -euo pipefail
export LC_ALL=C

fail() {
    printf 'bundle_preflight=fail\nreason=%s\n' "$1" >&2
    exit 1
}

if [[ $# -ne 3 ]]; then
    printf 'Usage: assess_macos_app.sh /Volumes/<volume>/<app>.app <approved-bundle-id> <approved-team-id>\n' >&2
    printf 'Run on a network-isolated Mac and obtain both expected IDs independently of the candidate.\n' >&2
    exit 2
fi

app=$1
expected_bundle_id=$2
expected_team_id=$3
bundle_id_pattern='^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$'
team_id_pattern='^[A-Z0-9]{10}$'
executable_name_pattern='^[A-Za-z0-9][A-Za-z0-9._-]*$'
arm64_executable_pattern='Mach-O 64-bit executable arm64([[:space:]]|[]]|$)'

[[ $expected_bundle_id =~ $bundle_id_pattern ]] || fail invalid_expected_bundle_id
[[ $expected_team_id =~ $team_id_pattern ]] || fail invalid_expected_team_id
[[ $(/usr/bin/uname -s 2>/dev/null) == Darwin ]] || fail macos_required

[[ $app == /Volumes/*/?*.app && $app != *[[:cntrl:]]* &&
   $app != *//* && $app != */./* && $app != */../* ]] || fail invalid_app_path

# Check each component before descending into the next one.
volume_relative=${app#/Volumes/}
volume="/Volumes/${volume_relative%%/*}"
directory=/Volumes
remaining=$volume_relative
[[ -d $directory && ! -L $directory ]] || fail unsafe_volume_directory
while [[ -n $remaining ]]; do
    directory="$directory/${remaining%%/*}"
    [[ -d $directory && ! -L $directory ]] || fail unsafe_app_directory
    [[ $remaining == */* ]] || break
    remaining=${remaining#*/}
done

volumes_device=$(/usr/bin/stat -f '%d' /Volumes 2>/dev/null) || fail volume_stat_failed
volume_device=$(/usr/bin/stat -f '%d' "$volume" 2>/dev/null) || fail volume_stat_failed
app_device=$(/usr/bin/stat -f '%d' "$app" 2>/dev/null) || fail volume_stat_failed
[[ $volume_device != "$volumes_device" && $app_device == "$volume_device" ]] || fail mounted_volume_required

contents="$app/Contents"
info="$contents/Info.plist"
runtime="$contents/Resources/sidecar/runtime"
for directory in "$contents" "$contents/MacOS" "$contents/Resources" \
    "$contents/Resources/sidecar" "$runtime"; do
    [[ -d $directory && ! -L $directory ]] || fail unsafe_bundle_directory
done
[[ -f $info && ! -L $info ]] || fail unsafe_bundle_plist

plist_string() {
    # Preserve trailing newlines in the value so comparison rejects them.
    /usr/bin/plutil -extract "$1" raw -expect string -n -o - "$info" 2>/dev/null && printf '.'
}

bundle_id=$(plist_string CFBundleIdentifier) || fail unreadable_bundle_id
[[ ${bundle_id%.} == "$expected_bundle_id" ]] || fail bundle_id_mismatch
executable_name=$(plist_string CFBundleExecutable) || fail unreadable_executable_name
executable_name=${executable_name%.}
[[ $executable_name =~ $executable_name_pattern && $executable_name != drishtinet-sidecar ]] || fail invalid_executable_name

main_executable="$contents/MacOS/$executable_name"
launcher="$contents/MacOS/drishtinet-sidecar"
engine="$runtime/drishtinet-engine"

file_type() {
    /usr/bin/file -b -E -m /usr/share/file/magic.mgc "$1" 2>/dev/null
}

for executable in "$main_executable" "$launcher" "$engine"; do
    [[ -f $executable && ! -L $executable && -x $executable ]] || fail unsafe_bundle_executable
    kind=$(file_type "$executable") || fail executable_inspection_failed
    [[ $kind == Mach-O* && $kind =~ $arm64_executable_pattern ]] || fail arm64_executable_required
done

developer_id_requirement='anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
developer_id_requirement+=' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
developer_id_requirement+=" and certificate leaf[subject.OU] = \"$expected_team_id\""
bundle_requirement="identifier \"$expected_bundle_id\" and $developer_id_requirement"

/usr/bin/codesign --verify --deep --strict --all-architectures "$app" >/dev/null 2>&1 && \
    /usr/bin/codesign --verify --strict --all-architectures \
        -R "=$bundle_requirement" "$app" >/dev/null 2>&1 || fail bundle_signature_rejected

# Mach-O files in Resources are sealed as data and need their own signature verification.
if ! /usr/bin/find -P "$contents" -xdev -type f -print0 2>/dev/null | (
    while IFS= read -r -d '' nested; do
        [[ $nested != "$main_executable" ]] || continue
        kind=$(file_type "$nested") || exit 1
        [[ $kind == Mach-O* ]] || continue
        /usr/bin/codesign --verify --strict --all-architectures \
            -R "=$developer_id_requirement" "$nested" >/dev/null 2>&1 || exit 1
    done
); then
    fail nested_code_verification_failed
fi

printf 'bundle_preflight=pass\nbundle_id=%s\nteam_id=%s\narchitecture=arm64\n' \
    "$expected_bundle_id" "$expected_team_id"
printf 'notarization_evidence=required\nmacos_install_behavior_evidence=required\n'
