# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Central Portal API access for publish.sh and promote.sh. Source it; it sets `portal` and `token`
# and defines portal_curl.
#
# The token is a Sonatype Central Portal "user token" (not the account login), fetched from
# Secrets Manager. It behaves like base64(username:password) over Bearer auth.

portal=https://central.sonatype.com/api/v1/publisher
token_secret_id=maven-accp-release

token=$(aws secretsmanager get-secret-value --secret-id "$token_secret_id" --query SecretString --output text \
  | python3 -c "
import base64, json, sys
secret = json.load(sys.stdin)
print(base64.b64encode(f\"{secret['username']}:{secret['password']}\".encode()).decode(), end='')
")
echo "::add-mask::$token"

# Feeds the Authorization header to curl as a config on stdin, keeping the token out of curl's argv
# (and so out of the process table). printf is a bash builtin, so it never spawns with the token.
portal_curl() {
  printf 'header = "Authorization: Bearer %s"\n' "$token" \
    | curl --config - --fail --silent --show-error "$@"
}
