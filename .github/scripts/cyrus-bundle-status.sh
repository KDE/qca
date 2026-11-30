#!/usr/bin/env bash
# Report the missing platforms for a dependency release without modifying it.
# An absent release is a cache miss; other API errors must fail the caller.
set -euo pipefail

tag=${1:?dependency release tag required}
include_x86=${2:?include Android x86 (true or false)}
include_macos_arm64=${3:-true}
repo=${GITHUB_REPOSITORY:?repository required}
case "$include_x86" in
    true|false) ;;
    *) echo "Invalid include_android_x86: $include_x86" >&2; exit 1 ;;
esac

case "$include_macos_arm64" in
    true|false) ;;
    *) echo "Invalid include_macos_arm64: $include_macos_arm64" >&2; exit 1 ;;
esac

platforms='["windows-x64","macos-arm64","macos-x86_64","android-arm64-v8a","android-x86_64"]'
if [[ "$include_macos_arm64" == false ]]; then
    platforms=$(jq -c 'map(select(. != "macos-arm64"))' <<< "$platforms")
fi
if [[ "$include_x86" == true ]]; then
    platforms=$(jq -c '. + ["android-x86"]' <<< "$platforms")
fi

error_file=$(mktemp)
trap 'rm -f "$error_file"' EXIT
if release=$(gh api "repos/$repo/releases/tags/$tag" 2>"$error_file"); then
    jq -e --arg tag "$tag" '.tag_name == $tag and (.assets | type == "array")' <<< "$release" >/dev/null
elif grep -q '(HTTP 404)' "$error_file"; then
    release=null
else
    cat "$error_file" >&2
    exit 1
fi

jq -c --arg prefix "${tag#deps-}-" --argjson platforms "$platforms" '
    . as $release
    | [(.assets // [])[] | select(.state == "uploaded" and .size > 0) | .name] as $uploaded
    | {release_exists: ($release != null),
       missing: [$platforms[] | . as $platform
                 | select(($uploaded | index($prefix + $platform + ".tar.gz")) == null)]}
' <<< "$release"
