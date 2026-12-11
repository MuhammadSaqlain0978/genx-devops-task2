# Read-only access to one KV v2 secret: secret/demo-a.
# KV v2 keeps secret data under "data/", so the CLI command
#   vault kv get -mount=secret demo-a
# is really GET /v1/secret/data/demo-a. The policy must use that API path.
path "secret/data/demo-a" {
  capabilities = ["read"]
}
