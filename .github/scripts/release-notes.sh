#!/usr/bin/env bash
# release-notes.sh TAG — prints the GitHub release notes for TAG (vX.Y.Z):
# the CHANGELOG.md section for X.Y.Z, followed by a compare link to the
# previous tag. It fails when the section is missing or empty, so a tag cut
# without its CHANGELOG entry never publishes a release. release.yml feeds the
# output to GoReleaser (--release-notes); ci.yml runs it on the newest section
# so a broken script surfaces on an ordinary PR, not at tag time.
set -euo pipefail

tag=${1:?usage: release-notes.sh vX.Y.Z}
version=${tag#v}
changelog=${CHANGELOG:-CHANGELOG.md}

# The section runs from its "## [X.Y.Z]" heading (exact version, so 0.3.0
# never matches 0.30.0) to the next "## [" heading; leading blank lines are
# dropped and command substitution trims the trailing ones.
body=$(awk -v v="$version" '
  index($0, "## [" v "]") == 1 { found = 1; next }
  found && /^## \[/ { exit }
  found
' "$changelog" | sed -e '/./,$!d')

if [ -z "$(printf '%s' "$body" | tr -d '[:space:]')" ]; then
  echo "release-notes.sh: $changelog has no (or an empty) section for $version" >&2
  exit 1
fi

# GitHub renders a release body like a comment: every newline is a line
# break. CHANGELOG.md keeps each paragraph and list item on one line; any
# wrapped lines that slip in are joined here so the page still reflows.
# Headings (# at column 0), list items, table rows, block quotes and rules
# start a new line; blank lines end one; a paragraph keeps its first line's
# indent (a list item's later paragraph stays inside the item); fenced code
# blocks pass through untouched.
body=$(printf '%s\n' "$body" | awk '
  function flush() { if (cur != "") print cur; cur = ""; curind = -1 }
  function indent(s) { return match(s, /[^[:space:]]/) - 1 }
  BEGIN { curind = -1 }
  /^[[:space:]]*(```|~~~)/ { flush(); print; fence = !fence; next }
  fence { print; next }
  /^[[:space:]]*$/ { flush(); print; next }
  /^#+([[:space:]]|$)/ || /^[[:space:]]*\|/ || /^[[:space:]]*(-{3,}|\*{3,}|_{3,})[[:space:]]*$/ { flush(); print; next }
  /^[[:space:]]*(>|[-*+][[:space:]])/ { flush(); cur = $0; curind = indent($0); next }
  /^[[:space:]]*[0-9]+[.)][[:space:]]/ {
    # An ordered marker opens a block at a block start, as a sibling of the
    # current list item, or when it starts at 1; otherwise it is wrapped text
    # (CommonMark: only a list starting at 1 may interrupt a paragraph).
    if (cur == "" || (curind >= 0 && indent($0) <= curind) || $0 ~ /^[[:space:]]*1[.)][[:space:]]/) {
      flush(); cur = $0; curind = indent($0); next
    }
  }
  {
    if (cur == "") { cur = $0; next }
    line = $0
    sub(/^[[:space:]]+/, "", line)
    cur = cur " " line
  }
  END { flush() }
')

printf '%s\n' "$body"

prev=$(git describe --tags --abbrev=0 "$tag^" 2>/dev/null || true)
if [ -n "$prev" ]; then
  repo=${GITHUB_REPOSITORY:-robsonek/berth}
  printf '\n---\n\n**Full changelog:** https://github.com/%s/compare/%s...%s\n' "$repo" "$prev" "$tag"
fi
