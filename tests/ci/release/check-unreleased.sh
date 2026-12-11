#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that VERSION has not been released, on Maven Central or as a GitHub Release, and that
# CHANGELOG.md has a section for it. Any response other than "found" or "not found" fails the
# check, so a network error never passes as "unreleased".
#
# Usage: check-unreleased.sh VERSION   (run from the repository root; GITHUB_REPOSITORY and
#        GH_TOKEN select and authenticate the GitHub Releases lookup)
set -euo pipefail

version=$1
repo=${GITHUB_REPOSITORY:-corretto/amazon-corretto-crypto-provider}
errors=0

if grep -qE "^## ${version//./\\.}\$" CHANGELOG.md; then
  echo "ok: CHANGELOG.md has a $version section"
else
  echo "::error file=CHANGELOG.md::CHANGELOG.md has no '## $version' section"
  errors=$((errors + 1))
fi

# Prints the HTTP status of a GET, retrying transient failures.
status() {
  curl --silent --output /dev/null --write-out '%{http_code}' --location \
    --retry 3 --retry-delay 5 "$@"
}

expect_absent() {
  local what=$1 code=$2
  case "$code" in
    404) echo "ok: $what not found" ;;
    200) echo "::error::$what already exists"; errors=$((errors + 1)) ;;
    *) echo "::error::$what lookup returned HTTP $code"; errors=$((errors + 1)) ;;
  esac
}

for artifact in AmazonCorrettoCryptoProvider AmazonCorrettoCryptoProvider-FIPS; do
  expect_absent "Maven Central $artifact $version" \
    "$(status "https://repo1.maven.org/maven2/software/amazon/cryptools/$artifact/$version/$artifact-$version.pom")"
done

auth=()
if [ -n "${GH_TOKEN:-}" ]; then
  auth=(--header "Authorization: Bearer $GH_TOKEN")
fi
expect_absent "GitHub Release $version" \
  "$(status "${auth[@]}" --header 'Accept: application/vnd.github+json' "https://api.github.com/repos/$repo/releases/tags/$version")"

if [ "$errors" -ne 0 ]; then
  exit 1
fi
