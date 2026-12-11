#!/usr/bin/env bash
# check.sh - verifies the demo-a-reader Vault policy on a fresh dev server.
# Usage:  ./check.sh

set -u
cd "$(dirname "$0")"
mkdir -p evidence

# Send all output to screen + log file, hiding anything that looks like a token.
exec > >(sed -E 's/hv[sbr]\.[A-Za-z0-9_.-]+/[REDACTED]/g; s/root-[0-9a-f]{32}/[REDACTED]/g' | tee evidence/check-output.log) 2>&1

export VAULT_ADDR=http://127.0.0.1:8200
FAILED=0

# Expect a vault CLI command to be DENIED with 403 permission denied.
expect_deny() {
  local desc="$1"; shift
  echo "TEST (expect DENY): $desc"
  OUTPUT=$("$@" 2>&1); STATUS=$?
  if [ $STATUS -ne 0 ] && echo "$OUTPUT" | grep -q "Code: 403" && echo "$OUTPUT" | grep -q "permission denied"; then
    echo "  -> PASS (403 permission denied)"
  else
    echo "  -> FAIL (exit $STATUS, expected 403 permission denied): $(echo "$OUTPUT" | head -n 3)"
    FAILED=1
  fi
}

echo "=== SETUP: start a fresh Vault dev server ==="
if curl -s -o /dev/null "$VAULT_ADDR/v1/sys/health"; then
  echo "Port 8200 is busy. Stop the other Vault server (Ctrl-C) and run again."; exit 1
fi
ROOT_TOKEN="root-$(openssl rand -hex 16)"
VAULT_DEV_ROOT_TOKEN_ID="$ROOT_TOKEN" vault server -dev -dev-no-store-token > /dev/null 2>&1 &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null; rm -f /tmp/assessment-existing.hcl' EXIT
until curl -s -o /dev/null "$VAULT_ADDR/v1/sys/health"; do sleep 1; done
date -u '+Run at %Y-%m-%d %H:%M:%S UTC'

echo -e "\n=== SETUP (root token) ==="
export VAULT_TOKEN=$ROOT_TOKEN
vault version
vault secrets list -detailed | grep '^secret/' | awk '{print "secret/ mount:", $2, $10}'
if ! vault secrets list -detailed | grep '^secret/' | grep -q 'version:2'; then
  echo "secret/ is not KV v2 - stopping."; exit 1
fi

vault policy write demo-a-reader demo-a-reader.hcl
cat << 'HCL' > /tmp/assessment-existing.hcl
path "secret/data/placeholder" {
  capabilities = ["read"]
}
HCL
vault policy write assessment-existing /tmp/assessment-existing.hcl

echo "Running: vault token create -policy=demo-a-reader -no-default-policy"
TOKEN_JSON=$(VAULT_FORMAT=json vault token create -policy=demo-a-reader -no-default-policy)
RESTRICTED_TOKEN=$(echo "$TOKEN_JSON" | jq -r .auth.client_token)
POLICIES=$(echo "$TOKEN_JSON" | jq -c '.auth | {policies, token_policies, identity_policies: (.identity_policies // [])}')
unset TOKEN_JSON
if [ -z "$RESTRICTED_TOKEN" ] || [ "$RESTRICTED_TOKEN" = null ]; then
  echo "Token creation failed - stopping."; exit 1
fi
echo "Token policies (token not shown): $POLICIES"
if [ "$POLICIES" != '{"policies":["demo-a-reader"],"token_policies":["demo-a-reader"],"identity_policies":[]}' ]; then
  echo "  -> FAIL (token has unexpected policies)"; FAILED=1
else
  echo "  -> PASS (only demo-a-reader)"
fi
# Self-inspection: expected to be denied (no default policy). We only note it; the policy is not widened.
VAULT_TOKEN=$RESTRICTED_TOKEN vault token lookup > /dev/null 2>&1 \
  && echo "Self-lookup: allowed" || echo "Self-lookup: denied (expected, policy not widened)"

echo -e "\n=== PHASE 1: secrets absent (restricted token) ==="
export VAULT_TOKEN=$RESTRICTED_TOKEN
expect_deny "Create secret/demo-a" vault kv put -mount=secret demo-a value=dummy
expect_deny "Create secret/demo-b" vault kv put -mount=secret demo-b value=dummy

echo -e "\n=== PHASE 2: root creates the secrets ==="
export VAULT_TOKEN=$ROOT_TOKEN
vault kv put -mount=secret demo-a value=dummy > /dev/null
vault kv put -mount=secret demo-b value=dummy > /dev/null
echo "Created secret/demo-a and secret/demo-b with value=dummy"

echo -e "\n=== PHASE 3: secrets exist (restricted token) ==="
export VAULT_TOKEN=$RESTRICTED_TOKEN
echo "TEST (expect ALLOW): Read secret/demo-a"
if vault kv get -mount=secret demo-a | grep -E '^value'; then
  echo "  -> PASS (allowed)"
else
  echo "  -> FAIL (expected success)"; FAILED=1
fi
expect_deny  "Read secret/demo-b"   vault kv get -mount=secret demo-b
expect_deny  "Update secret/demo-a" vault kv put -mount=secret demo-a value=dummy
expect_deny  "Update secret/demo-b" vault kv put -mount=secret demo-b value=dummy

echo -e "\n=== PHASE 4: ACL policy administration (restricted token) ==="
expect_deny "List ACL policies"          vault policy list
expect_deny "Read assessment-existing"   vault policy read assessment-existing
expect_deny "Create assessment-new"      vault policy write assessment-new /tmp/assessment-existing.hcl
expect_deny "Update assessment-existing" vault policy write assessment-existing /tmp/assessment-existing.hcl
expect_deny "Delete assessment-existing" vault policy delete assessment-existing

echo -e "\n=== CLEANUP ==="
export VAULT_TOKEN=$ROOT_TOKEN
vault token revoke -self > /dev/null      # revokes root and the restricted token
unset VAULT_TOKEN ROOT_TOKEN RESTRICTED_TOKEN
echo "Tokens revoked; dev server stops now (all data was in memory)."

if [ $FAILED -eq 0 ]; then
  echo -e "\nALL CHECKS PASSED"
else
  echo -e "\nSOME CHECKS FAILED"; exit 1
fi

