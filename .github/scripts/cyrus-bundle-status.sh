#!/usr/bin/env bash
# Report missing bundles and releases without modifying them.
# An absent release is a cache miss; other API errors must fail the caller.
set -euo pipefail

tag=${1:?dependency release tag required}
include_x86=${2:?include Android x86 (true or false)}
include_macos_arm64=${3:-true}
windows_tag=${4:-$tag}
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
read_release() {
    local release_tag=$1 release
    if release=$(gh api "repos/$repo/releases/tags/$release_tag" 2>"$error_file"); then
        jq -ce --arg tag "$release_tag" 'select(.tag_name == $tag and (.assets | type == "array"))' <<< "$release"
    elif grep -q '(HTTP 404)' "$error_file"; then
        echo null
    else
        cat "$error_file" >&2
        return 1
    fi
}

release=$(read_release "$tag")
windows_release=$release
if [[ "$windows_tag" != "$tag" ]]; then
    windows_release=$(read_release "$windows_tag")
fi

jq -cn --arg tag "$tag" --arg windows_tag "$windows_tag" --argjson platforms "$platforms" \
    --argjson release "$release" --argjson windows_release "$windows_release" '
    def missing_bundle($release; $tag; $platform):
        [($release.assets // [])[] | select(.state == "uploaded" and .size > 0) | .name]
        | index(($tag | ltrimstr("deps-")) + "-" + $platform + ".tar.gz") == null;

    {release_exists: (($release != null) and ($windows_release != null)),
     missing_releases: ([($tag | select($release == null)),
                         ($windows_tag | select($windows_release == null))] | unique),
     missing: [$platforms[] as $platform
               | select(if $platform == "windows-x64"
                        then missing_bundle($windows_release; $windows_tag; $platform)
                        else missing_bundle($release; $tag; $platform) end)
               | $platform]}
'
