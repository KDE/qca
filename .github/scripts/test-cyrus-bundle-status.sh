#!/usr/bin/env bash
# Exercise the read-only preflight without contacting or mutating releases.
set -euo pipefail

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export GITHUB_REPOSITORY=example/qca
export MOCK_RELEASE="$dir/release.json"
export MOCK_STATUS=ok
export MOCK_WINDOWS_RELEASE="$dir/windows.json"
export MOCK_WINDOWS_STATUS=ok
export PATH="$dir:$PATH"
tag=deps-cyrus-sasl-1.2.3-r4
windows_tag=deps-cyrus-sasl-1.2.3-r5
script="$(dirname "$0")/cyrus-bundle-status.sh"

cat > "$dir/gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
    'api repos/example/qca/releases/tags/deps-cyrus-sasl-1.2.3-r4')
        status=$MOCK_STATUS release=$MOCK_RELEASE ;;
    'api repos/example/qca/releases/tags/deps-cyrus-sasl-1.2.3-r5')
        status=$MOCK_WINDOWS_STATUS release=$MOCK_WINDOWS_RELEASE ;;
    *) exit 1 ;;
esac
case "$status" in
    ok) cat "$release" ;;
    missing) echo 'gh: Not Found (HTTP 404)' >&2; exit 1 ;;
    forbidden) echo 'gh: Forbidden (HTTP 403)' >&2; exit 1 ;;
esac
MOCK
chmod +x "$dir/gh"

jq -n --arg tag "$tag" '{
    tag_name: $tag,
    assets: ["windows-x64","macos-arm64","macos-x86_64","android-arm64-v8a","android-x86_64"]
        | map({name: ("cyrus-sasl-1.2.3-r4-" + . + ".tar.gz"), state: "uploaded", size: 1})
}' > "$MOCK_RELEASE"

bash "$script" "$tag" false | jq -e '.release_exists and .missing == []'
bash "$script" "$tag" true | jq -e '.missing == ["android-x86"]'

jq -n --arg tag "$windows_tag" '{
    tag_name: $tag,
    assets: [{name: "cyrus-sasl-1.2.3-r5-windows-x64.tar.gz", state: "uploaded", size: 1}]
}' > "$MOCK_WINDOWS_RELEASE"
bash "$script" "$tag" false true "$windows_tag" | jq -e '.release_exists and .missing == []'
MOCK_WINDOWS_STATUS=missing bash "$script" "$tag" false true "$windows_tag" |
    jq -e --arg tag "$windows_tag" '(.release_exists | not) and .missing == ["windows-x64"] and .missing_releases == [$tag]'
if MOCK_WINDOWS_STATUS=forbidden bash "$script" "$tag" false true "$windows_tag"; then
    echo "A Windows release API error must not be treated as a cache miss" >&2
    exit 1
fi

jq '.assets[0].state = "starter" | .assets[1].size = 0' "$MOCK_RELEASE" > "$dir/partial.json"
mv "$dir/partial.json" "$MOCK_RELEASE"
bash "$script" "$tag" false | jq -e '.missing == ["windows-x64","macos-arm64"]'
bash "$script" "$tag" false true "$windows_tag" | jq -e '.release_exists and .missing == ["macos-arm64"]'

# Routine CI does not require ARM64 macOS or legacy Android x86.
bash "$script" "$tag" false false | jq -e '.missing == ["windows-x64"]'
bash "$script" "$tag" true false | jq -e '.missing == ["windows-x64","android-x86"]'
MOCK_STATUS=missing bash "$script" "$tag" false false | jq -e '(.release_exists | not) and (.missing == ["windows-x64","macos-x86_64","android-arm64-v8a","android-x86_64"])'

MOCK_STATUS=missing bash "$script" "$tag" true | jq -e '(.release_exists | not) and (.missing | length == 6)'
if MOCK_STATUS=forbidden bash "$script" "$tag" false; then
    echo "An API error must not be treated as a cache miss" >&2
    exit 1
fi
echo "Cyrus bundle preflight tests passed"
