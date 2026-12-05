#!/bin/sh
# Node filesystem collector for experiment 02. Runs INSIDE the node:
#
#   podman exec -i <node> sh -s < collect-node.sh > node.raw
#
# Given a directory as its first argument it searches that instead, which is
# how the artefact collector runs it over an unpacked container image.
#
# It searches the whole filesystem for certificate and key material by content,
# not by path, so it needs no knowledge of where Kubernetes keeps things.
#
# What leaves the node:
#   #FILE <path>  followed by the CERTIFICATE and PUBLIC KEY PEM blocks in it
#   #B64 <path>   followed by certificates found base64-encoded inside the file
#   #KEY <path>   a private key is present (no content)
#   #JWT <path> <header>  a JWT is present; only its header segment is copied
#
# Private keys, JWT payloads and JWT signatures are never written to stdout.
set -u
ROOT=${1:-/}

EXCLUDE="--exclude-dir=proc --exclude-dir=sys --exclude-dir=dev"
B64_PEM='LS0tLS1CRUdJTi'                 # base64 of "-----BEGIN"
B64_CERT='LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS' # base64 of "-----BEGIN CERTIFICATE"

# Proof that the search ran: an empty result after this line means "looked and
# found nothing", no line at all means the collector never ran.
echo "#SCANNED $ROOT"

public_pem() {
  awk '/-----BEGIN (CERTIFICATE|PUBLIC KEY)-----/{p=1} p{print} /-----END (CERTIFICATE|PUBLIC KEY)-----/{p=0}'
}

# shellcheck disable=SC2086
grep -rlIE 'BEGIN (CERTIFICATE|PUBLIC KEY)-----' "$ROOT" $EXCLUDE 2>/dev/null | while IFS= read -r f; do
  echo "#FILE $f"
  public_pem < "$f"
done

# shellcheck disable=SC2086
grep -rlI "$B64_CERT" "$ROOT" $EXCLUDE 2>/dev/null | while IFS= read -r f; do
  echo "#B64 $f"
  grep -oE "$B64_CERT[A-Za-z0-9+/=]+" "$f" | while IFS= read -r blob; do
    echo "$blob" | base64 -d 2>/dev/null | public_pem
    echo
  done
done

# shellcheck disable=SC2086
grep -rlIE -- '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----' "$ROOT" $EXCLUDE 2>/dev/null | while IFS= read -r f; do
  echo "#KEY $f"
done

# Private keys embedded as base64 (kubeconfig files). Decoded only to test for
# the marker; the decoded bytes go to grep -q and nowhere else.
# shellcheck disable=SC2086
grep -rlI "$B64_PEM" "$ROOT" $EXCLUDE 2>/dev/null | while IFS= read -r f; do
  grep -oE "$B64_PEM[A-Za-z0-9+/=]+" "$f" | while IFS= read -r blob; do
    if echo "$blob" | base64 -d 2>/dev/null | grep -q 'PRIVATE KEY-----'; then
      echo "#KEY $f"
      break
    fi
  done
done

# shellcheck disable=SC2086
grep -rlIE '^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+.' "$ROOT" $EXCLUDE 2>/dev/null | while IFS= read -r f; do
  echo "#JWT $f $(head -c 600 "$f" | cut -d. -f1)"
done
