#!/bin/sh
# Determine the next semantic version tag from existing tags. First release is
# always v0.1.0. Later releases bump patch by default; a "Release: minor" or
# "Release: major" trailer in the tested commit message selects a larger bump.
set -eu

mode="${1:-auto}"
if [ "$mode" = "" ]; then
    mode=auto
fi

latest=$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-version:refname | head -n 1)
if [ -z "$latest" ]; then
    echo "v0.1.0"
    exit 0
fi

parsed=$(printf '%s\n' "$latest" | sed -n 's/^v\([0-9][0-9]*\)\.\([0-9][0-9]*\)\.\([0-9][0-9]*\)$/\1 \2 \3/p')
if [ -z "$parsed" ]; then
    echo "invalid latest version tag: $latest" >&2
    exit 1
fi
set -- $parsed
major=$1
minor=$2
patch=$3

if [ "$mode" = "auto" ]; then
    trailer=$(git log -1 --format=%B | tr '[:upper:]' '[:lower:]' | sed -n 's/^release:[[:space:]]*\(patch\|minor\|major\)[[:space:]]*$/\1/p' | tail -n 1)
    mode=${trailer:-patch}
fi

case "$mode" in
    patch) patch=$((patch + 1)) ;;
    minor) minor=$((minor + 1)); patch=0 ;;
    major) major=$((major + 1)); minor=0; patch=0 ;;
    *) echo "invalid bump mode: $mode (use auto, patch, minor or major)" >&2; exit 1 ;;
esac

printf 'v%s.%s.%s\n' "$major" "$minor" "$patch"
