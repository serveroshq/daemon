#!/usr/bin/env bash
# Writes a release's notes from the commits since the release before it, so
# work pushed straight to main is in them too. Panels show these to people
# before they update. Used by .github/workflows/release.yml.
#
# An annotated tag's message goes on top, as the reason to update:
#   git tag -a v0.1.1-pre.70 -m "Fixes updates that undid themselves."
#
#   REPO      owner/name
#   TAG       the tag being released
#   GH_TOKEN  a token that can read the repository
set -euo pipefail

previous="$(gh release list --repo "$REPO" --limit 50 --json tagName,isDraft --jq "[.[] | select(.isDraft | not) | .tagName | select(. != \"$TAG\")][0] // empty")"

why=""
read -r type object < <(gh api "repos/$REPO/git/ref/tags/$TAG" --jq '[.object.type, .object.sha] | @tsv')
if [ "$type" = "tag" ]; then
    why="$(gh api "repos/$REPO/git/tags/$object" --jq '.message' | sed '/^-----BEGIN /,$d')"
fi

changes=""
dependencies=""
if [ -n "$previous" ]; then
    while IFS=$'\t' read -r sha subject login; do
        [ -n "$subject" ] || continue
        # Only what the daemon is built from. READMEs and CI say nothing to a machine.
        files="$(gh api "repos/$REPO/commits/$sha" --jq '.files[].filename')"
        grep -qvE '^(\.github|docs|tests|scripts)/|\.md$' <<< "$files" || continue
        case "$login" in
            'dependabot[bot]') dependencies+="- $subject"$'\n' ;;
            '') changes+="- $subject"$'\n' ;;
            *) changes+="- $subject, by @$login"$'\n' ;;
        esac
    done < <(gh api "repos/$REPO/compare/$previous...$TAG" --paginate --jq '.commits[] | [.sha, (.commit.message | split("\n")[0]), (.author.login // "")] | @tsv')
fi

[ -z "$why" ] || printf '%s\n\n' "$why"
[ -z "$changes" ] || printf '## Changes\n\n%s\n' "$changes"
[ -z "$dependencies" ] || printf '## Dependencies\n\n%s\n' "$dependencies"
[ -z "$previous" ] || printf 'Everything in this release: https://github.com/%s/compare/%s...%s\n' "$REPO" "$previous" "$TAG"
