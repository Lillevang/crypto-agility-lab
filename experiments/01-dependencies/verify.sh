#!/usr/bin/env bash
# Positive and negative verification of the experiment 01 baseline.
# Usage: verify.sh <pki-dir> [host:port]
set -uo pipefail

pki="${1:?usage: verify.sh <pki-dir> [host:port]}"
target="${2:-localhost:8443}"
fail=0

check() { # check <description> <expected: pass|fail> <command...>
  local desc="$1" expect="$2"; shift 2
  local outcome=fail
  "$@" >/dev/null 2>&1 && outcome=pass
  if [[ "$outcome" == "$expect" ]]; then
    echo "ok    $desc"
  else
    echo "FAIL  $desc (expected command to $expect)"
    fail=1
  fi
}

s_client() { openssl s_client -connect "$target" -servername localhost -CAfile "$pki/ca.crt" -verify_return_error "$@" </dev/null; }

echo "# positive"
check "client trusting the lab CA gets HTTP 200" pass \
  curl -fsS --cacert "$pki/ca.crt" "https://$target/"
check "frontend -> backend TLS hop succeeds" pass \
  bash -c "curl -fsS --cacert '$pki/ca.crt' 'https://$target/' | jq -e '.backend.ok == true'"
check "TLS 1.3 handshake with RSA signature algorithms" pass \
  s_client -tls1_3 -sigalgs "rsa_pss_rsae_sha256"
check "TLS 1.2 with ECDHE key exchange is still accepted" pass \
  s_client -tls1_2 -cipher "ECDHE-RSA-AES128-GCM-SHA256"

echo "# negative"
check "client without the lab CA rejects the certificate" fail \
  curl -fsS "https://$target/"
check "certificate is not valid for another hostname" fail \
  curl -fsS --cacert "$pki/ca.crt" --resolve "other.example:${target##*:}:127.0.0.1" "https://other.example:${target##*:}/"
check "client offering only ECDSA signature algorithms cannot connect" fail \
  s_client -sigalgs "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384"
check "TLS 1.2 with static RSA key exchange is refused" fail \
  s_client -tls1_2 -cipher "AES128-GCM-SHA256"

exit "$fail"
