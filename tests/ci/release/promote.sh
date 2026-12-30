#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Publishes staged Central Portal deployments to Maven Central and waits until both are PUBLISHED.
# This cannot be undone: Maven Central never deletes or replaces a published version.
#
# Before publishing anything, checks that the deployments are exactly the non-FIPS and FIPS
# artifacts of VERSION and that neither has failed. The two publish independently, so one can
# succeed while the other fails. Rerunning is safe: only a VALIDATED deployment is published.
#
# Usage: promote.sh VERSION DEPLOYMENT_ID DEPLOYMENT_ID
set -euo pipefail

if [ $# -ne 3 ]; then
  echo "usage: $0 VERSION DEPLOYMENT_ID DEPLOYMENT_ID" >&2
  exit 2
fi
version=$1
shift

poll_seconds=${POLL_SECONDS:-15}
max_polls=${MAX_POLLS:-240}

source "$(dirname "$0")/portal-api.sh"

# Prints "<deploymentState> <purl>[,<purl>...]".
deployment_status() {
  portal_curl --request POST "$portal/status?id=$1" \
    | python3 -c "import json, sys; d = json.load(sys.stdin); print(d['deploymentState'], ','.join(d.get('purls') or []))"
}

purls=()
for id in "$@"; do
  for attempt in 1 2 3 4 5; do
    if status=$(deployment_status "$id"); then break; fi
    if [ "$attempt" -eq 5 ]; then
      echo "::error::Could not read the status of deployment $id; nothing was published by this run"
      exit 1
    fi
    sleep "$poll_seconds"
  done
  read -r state purl <<<"$status"
  echo "$id: $state $purl"
  case "$state" in
    VALIDATED|PUBLISHING|PUBLISHED) ;;
    *) echo "::error::Deployment $id is $state; nothing was published by this run"; exit 1 ;;
  esac
  purls+=("$purl")
done

prefix=pkg:maven/software.amazon.cryptools/AmazonCorrettoCryptoProvider
expected=$(printf '%s\n' "$prefix@$version" "$prefix-FIPS@$version" | sort)
actual=$(printf '%s\n' "${purls[@]}" | sort)
if [ "$actual" != "$expected" ]; then
  echo "::error::Deployments do not match version $version; nothing was published by this run"
  printf 'expected:\n%s\nactual:\n%s\n' "$expected" "$actual"
  exit 1
fi

for _ in $(seq 1 "$max_polls"); do
  published=0
  for id in "$@"; do
    if ! status=$(deployment_status "$id"); then
      echo "::warning::Status request for $id failed, retrying"
      continue
    fi
    state=${status%% *}
    echo "$id: $state"
    case "$state" in
      # A failed request may still have been accepted, so the next status decides whether to resend.
      VALIDATED)
        portal_curl --request POST "$portal/deployment/$id" \
          || echo "::warning::Publish request for $id failed, checking its state again"
        ;;
      PUBLISHING) ;;
      PUBLISHED) published=$((published + 1)) ;;
      *)
        echo "::error::Deployment $id is $state. The other deployment may already be published; check the Portal"
        exit 1
        ;;
    esac
  done
  if [ "$published" -eq $# ]; then
    echo "Published $version to Maven Central" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
    exit 0
  fi
  sleep "$poll_seconds"
done

echo "::error::Timed out waiting for PUBLISHED. Rerun this job to keep waiting"
exit 1
