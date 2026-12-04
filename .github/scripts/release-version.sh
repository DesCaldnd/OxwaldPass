#!/usr/bin/env bash
set -euo pipefail

# The newest stable tag is reused on retries of its commit. Releases from an
# older workflow run must never be published after a newer commit is released.
latest_tag=$(git tag --list --sort=-version:refname |
  awk '/^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/ && !found { print; found=1 }')
if [[ -n "$latest_tag" ]] && [[ $(git rev-parse "$latest_tag^{commit}") == "$GITHUB_SHA" ]]; then
  printf '%s\n' "$latest_tag"
  exit 0
fi

if [[ $(git rev-parse refs/remotes/origin/main) != "$GITHUB_SHA" ]]; then
  echo 'Skipping release because main has moved past this commit.' >&2
  exit 0
fi

if [[ -z "$latest_tag" ]]; then
  echo v0.1.0
  exit 0
fi

git merge-base --is-ancestor "$latest_tag^{commit}" "$GITHUB_SHA"
IFS=. read -r major minor patch <<< "${latest_tag#v}"
printf 'v%s.%s.%s\n' "$major" "$minor" "$((patch + 1))"
