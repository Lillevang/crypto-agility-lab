#!/usr/bin/env bash
# Kubernetes API collector for experiment 02.
#
#   collect-api.sh <user> <workloads.json> > api.raw
#
# Every request is made as <user> through impersonation, so the cluster's RBAC
# decides what the collector sees. A refused request is reported as
# "#DENIED <resource>", never as an empty result.
#
# What is written (same stream format as collect-node.sh):
#   #FILE <kind>/<namespace>/<name>:<key>   certificates found in the value
#   #B64  ...                                certificates base64-encoded inside it
#   #KEY  <kind>/<namespace>/<name>:<key>   a private key is present (no content)
#   #JWK  <path> <public JWK>                a public key the API server publishes
#
# Secret values pass through this script's pipes. Only certificate blocks are
# printed; private keys are tested for and dropped.
set -euo pipefail
user=$1
workloads=$2
k() { kubectl --as="$user" "$@"; }

public_pem() {
  awk '/-----BEGIN (CERTIFICATE|PUBLIC KEY)-----/{p=1} p{print} /-----END (CERTIFICATE|PUBLIC KEY)-----/{p=0}'
}

# stdin: lines of "<location>\t<base64 of the value>"
emit_values() {
  while IFS=$'\t' read -r loc b64; do
    value=$(base64 -d <<<"$b64" 2>/dev/null | tr -d '\0') || continue
    if grep -q 'BEGIN \(CERTIFICATE\|PUBLIC KEY\)-----' <<<"$value"; then
      echo "#FILE $loc"
      public_pem <<<"$value"
    fi
    if grep -q 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS' <<<"$value"; then
      echo "#B64 $loc"
      grep -oE 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS[A-Za-z0-9+/=]+' <<<"$value" | while read -r blob; do
        base64 -d <<<"$blob" 2>/dev/null | public_pem
        echo
      done
    fi
    if grep -q 'PRIVATE KEY-----' <<<"$value"; then
      echo "#KEY $loc"
    fi
  done
}

# list <resource> <jq expression giving a base64 string per data value>
list() {
  local resource=$1 encode=$2 json
  if ! json=$(k get "$resource" -A -o json 2>/dev/null); then
    echo "#DENIED $resource"
    return
  fi
  jq -r --arg kind "${resource%s}" '
    .items[] | . as $o | (.data // {}) | to_entries[]
    | "\($kind)/\($o.metadata.namespace)/\($o.metadata.name):\(.key)\t\(.value | '"$encode"')"' <<<"$json" | emit_values
}

echo "#API collected as $user"
list configmaps '@base64'
list secrets '.'

if jwks=$(k get --raw /openid/v1/jwks 2>/dev/null); then
  jq -c '.keys[]' <<<"$jwks" | while read -r key; do
    echo "#JWK /openid/v1/jwks $key"
  done
else
  echo "#DENIED /openid/v1/jwks"
fi

# Which workloads hold what, and which certificate files the control plane is
# configured with. Declared, not observed: these are names and paths.
if pods=$(k get pods -A -o json 2>/dev/null); then
  jq '{
    pods: [.items[] | {
      namespace: .metadata.namespace, name: .metadata.name,
      labels: (.metadata.labels // {}),
      owner_annotations: ((.metadata.annotations // {}) | with_entries(select(.key | test("owner|team|contact"; "i")))),
      secrets: [.spec.volumes[]? | .secret.secretName // empty],
      configmaps: [.spec.volumes[]? | .configMap.name // empty],
      service_account_token: ([.spec.volumes[]? | .projected.sources[]? | select(.serviceAccountToken)] | length > 0),
      crypto_flags: [.spec.containers[] | (.command // []) + (.args // []) | .[]
        | select(test("cert|key|-ca|tls|cipher|encryption"; "i"))]
    }],
    encryption_provider_config_flag: ([.items[] | select(.metadata.name | startswith("kube-apiserver"))
      | .spec.containers[].command[]? | select(startswith("--encryption-provider-config"))] | length > 0),
    apiserver_pods_seen: ([.items[] | select(.metadata.name | startswith("kube-apiserver"))] | length)
  }' <<<"$pods" > "$workloads"
else
  echo "#DENIED pods"
fi
