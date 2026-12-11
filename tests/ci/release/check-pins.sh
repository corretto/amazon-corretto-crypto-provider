#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Checks that the ACCP version and AWS-LC pins agree across build.gradle, TestUtil.java and the
# README version table. A stale TestUtil.java pin weakens the ML-KEM private-key-encoding
# assertions without failing any test.
#
# Usage: check-pins.sh   (run from the repository root)
set -euo pipefail

test_util=tst/com/amazon/corretto/crypto/provider/test/TestUtil.java
errors=0
hint="If this version is already released, move build.gradle to the next version and add its README row and CHANGELOG section in this PR"

extract() {
  local name=$1 file=$2 pattern=$3 value
  value=$(sed -nE "s/$pattern/\1/p" "$file")
  if [ -z "$value" ]; then
    echo "::error file=$file::Could not find $name in $file"
    exit 1
  fi
  echo "$value"
}

check() {
  local what=$1 expected=$2 actual=$3 file=$4
  if [ "$expected" = "$actual" ]; then
    echo "ok: $what = $actual"
  else
    echo "::error file=$file::$what is '$actual', expected '$expected' (from build.gradle)"
    errors=$((errors + 1))
  fi
}

version=$(extract version build.gradle "^version = '([^']+)'.*")
main_tag=$(extract awsLcMainTag build.gradle "^ext\.awsLcMainTag = '([^']+)'.*")
fips_tag=$(extract awsLcFipsTag build.gradle "^ext\.awsLcFipsTag = '([^']+)'.*")
echo "build.gradle: version $version, awsLcMainTag $main_tag, awsLcFipsTag $fips_tag"

check AWSLC_MAIN_PIN "$main_tag" "$(extract AWSLC_MAIN_PIN "$test_util" '.*AWSLC_MAIN_PIN = "([^"]+)";.*')" "$test_util"
check AWSLC_FIPS_PIN "$fips_tag" "$(extract AWSLC_FIPS_PIN "$test_util" '.*AWSLC_FIPS_PIN = "([^"]+)";.*')" "$test_util"

row=$(grep -E "^\| *${version//./\\.} *\|" README.md || true)
if [ -z "$row" ]; then
  echo "::error file=README.md::README version table has no row for $version"
  errors=$((errors + 1))
else
  readme_main=$(echo "$row" | awk -F'|' '{gsub(/ /, "", $3); print $3}')
  readme_fips=$(echo "$row" | awk -F'|' '{gsub(/ /, "", $4); print $4}')
  readme_errors=$errors
  check "README AWS-LC version for $version" "${main_tag#v}" "$readme_main" README.md
  check "README AWS-LC-FIPS version for $version" "${fips_tag#v}" "$readme_fips" README.md
  if [ "$errors" -ne "$readme_errors" ]; then
    echo "::error file=README.md::$hint"
  fi
fi

if [ "$errors" -ne 0 ]; then
  echo "$errors pin mismatch(es)"
  exit 1
fi
