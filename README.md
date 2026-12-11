# Task 2: Vault least-privilege policy

## Files

- `demo-a-reader.hcl` - the corrected policy
- `check.sh` - the check script
- `evidence/check-output.log` - output of the script (tokens hidden)

## Setup

```bash
brew tap hashicorp/tap
brew install hashicorp/tap/vault jq
chmod +x check.sh
./check.sh
```

The script starts a fresh `vault server -dev` on `http://127.0.0.1:8200`, runs all checks, and stops the server at the end. To rerun on a fresh server, run `./check.sh` again. Port 8200 must be free.

The script records the Vault version and confirms with `vault secrets list -detailed` that `secret/` is KV v2. It never enables KV v1.

## Policy decision

Old (inherited) policy:

```hcl
path "secret/data/*" {
  capabilities = ["read", "update"]
}
```

What the old policy allowed:

- Existing secrets: the job could read any app's secret and overwrite it, because `update` covers writes to existing secrets.
- Absent secrets: the job could not create new secrets, because that needs `create`, which was not granted.

The job only needs to read `demo-a`, so the new policy is:

```hcl
path "secret/data/demo-a" {
  capabilities = ["read"]
}
```

The new policy names one exact path, with no `*`, and grants only `read`.

### CLI path vs API path

`secret/` is KV v2, which stores secret data under `data/`. The same request looks like this:

- CLI: `vault kv get -mount=secret demo-a`
- API: `GET /v1/secret/data/demo-a`

Policies use the API path, so the policy must say `secret/data/demo-a`.

Older versions of demo-a (`?version=N`) use the same path, so they are readable too. They are the same secret, not a separate restriction.

## Verification procedure

1. Root token (setup only) does the following:
   - starts the server
   - checks KV v2
   - installs `demo-a-reader`
   - creates the disposable policy `assessment-existing` (`assessment-new` is left absent)
   - creates the token with exactly `vault token create -policy=demo-a-reader -no-default-policy`
2. The script checks that the token's policies are only `demo-a-reader`. Only policy names are logged, never the token. The token's self-lookup is denied, because it has no default policy. The policy is not widened for it.
3. Phase 1 (secrets absent, restricted token): creating demo-a and creating demo-b must both be denied.
4. Phase 2 (root): create demo-a and demo-b with `value=dummy`.
5. Phase 3 (restricted token):
   - read demo-a must work
   - read demo-b must be denied
   - updating demo-a or demo-b must be denied
6. Phase 4 (restricted token): these ACL policy actions must all be denied:
   - list policies
   - read `assessment-existing`
   - create `assessment-new`
   - update `assessment-existing`
   - delete `assessment-existing`
7. Cleanup: revoke the tokens and stop the server.

`VAULT_TOKEN` is set explicitly before each phase.

A denial passes only if the output has both `Code: 403` and `permission denied`. An unexpected success or any other error is a FAIL. The script ends with `ALL CHECKS PASSED` or `SOME CHECKS FAILED`.

## Safety

- Tokens are never printed. Anything that looks like a token is replaced with `[REDACTED]` in the log.
- All tokens are revoked at the end, and the dev server's data is deleted when it stops.
- Only dummy values are used.

## Limitations

- Dev mode only: in-memory storage, no TLS. This tests the policy, not a production setup.
- The token uses the default TTL, because it must be created with exactly the command above.
- Out of scope: AppRole, audit, Raft, TLS, snapshots and production hardening.
