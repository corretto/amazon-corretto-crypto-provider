#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Decides whether a release-build run may publish to Maven Central, before anything is built.
# Writes `version` (from build.gradle) and `promote` (true or false) to GITHUB_OUTPUT.
#
# A `release` run fails if the version is already on Maven Central. On a tag it promotes, and the
# tag must equal the version and be on main. On a branch it stops at Portal staging.
#
# Usage: preflight.sh SIGNING_KEYS   (from the root of a full-history checkout)
set -euo pipefail

signing_keys=$1
promote=false

version=$(sed -nE "s/^version = '([^']+)'.*/\1/p" build.gradle)
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error file=build.gradle::Cannot read a release version from build.gradle (got '$version')"
  exit 1
fi

if [ "$signing_keys" = release ]; then
  for artifact in AmazonCorrettoCryptoProvider AmazonCorrettoCryptoProvider-FIPS; do
    code=$(curl --silent --output /dev/null --write-out '%{http_code}' --retry 3 --retry-delay 5 \
      "https://repo1.maven.org/maven2/software/amazon/cryptools/$artifact/$version/$artifact-$version.pom") || true
    case "$code" in
      404) echo "ok: $artifact $version is not on Maven Central" ;;
      200) echo "::error::$artifact $version is already on Maven Central"; exit 1 ;;
      *) echo "::error::Maven Central lookup for $artifact $version returned HTTP $code"; exit 1 ;;
    esac
  done

  if [ "$GITHUB_REF_TYPE" = tag ]; then
    if [ "$GITHUB_REF_NAME" != "$version" ]; then
      echo "::error::Tag $GITHUB_REF_NAME does not match the build.gradle version $version"
      exit 1
    fi
    if ! git merge-base --is-ancestor HEAD origin/main; then
      echo "::error::Tag $GITHUB_REF_NAME is not on main"
      exit 1
    fi
    promote=true
  fi
fi

echo "Version $version, publish to Maven Central: $promote" | tee -a "$GITHUB_STEP_SUMMARY"
{
  echo "version=$version"
  echo "promote=$promote"
} >> "$GITHUB_OUTPUT"
