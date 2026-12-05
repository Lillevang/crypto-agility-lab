# Crypto Agility Lab task runner. `just` lists the recipes.
set shell := ["bash", "-euo", "pipefail", "-c"]

root := justfile_directory()
lab := root / ".lab"
pki := lab / "pki"
exp01 := root / "experiments/01-dependencies"
exp02 := root / "experiments/02-inventory"

# Pinned versions.
kind_version := "v0.33.0"
kind_sha256 := "aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d" # kind-linux-amd64
node_image := "kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0"

cluster := "crypto-lab"
image := "localhost/crypto-lab-apps:01"
scan_image := "localhost/crypto-lab-inventory:02"
theia_version := "v1.1.2"
cyclonedx_tag := "1.6.1"
cyclonedx_schema_sha256 := "efc54d749e32a6e16abd19394b80b4c67d846e12c782e04505130375f94ea541" # bom-1.6.schema.json

export PATH := root / "bin" + ":" + env_var("PATH")
export KIND_EXPERIMENTAL_PROVIDER := "podman"
# A lab-local kubeconfig: ~/.kube/config is never touched.
export KUBECONFIG := lab / "kubeconfig"

_default:
    @just --list --unsorted

# Download the pinned kind binary into ./bin (linux/amd64 only)
tools:
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p "{{root}}/bin"
    if [[ "$(kind version 2>/dev/null)" == *"{{kind_version}}"* ]]; then exit 0; fi
    curl -fsSLo "{{root}}/bin/kind" "https://github.com/kubernetes-sigs/kind/releases/download/{{kind_version}}/kind-linux-amd64"
    echo "{{kind_sha256}}  {{root}}/bin/kind" | sha256sum --check --quiet
    chmod +x "{{root}}/bin/kind"
    kind version

# Create the local cluster (rootless podman)
cluster-up: tools
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p "{{lab}}"
    if kind get clusters 2>/dev/null | grep -qx "{{cluster}}"; then
      # A node container left stopped (e.g. after a reboot) must be started first.
      podman start "{{cluster}}-control-plane" >/dev/null
      kind export kubeconfig --name "{{cluster}}" >/dev/null
    else
      kind create cluster --name "{{cluster}}" --image "{{node_image}}" --config "{{root}}/infra/kind/cluster.yaml"
    fi
    kubectl wait --for=condition=Ready nodes --all --timeout=120s

# Delete the cluster; generated keys and certificates in .lab/ are kept
cluster-down:
    kind delete cluster --name "{{cluster}}"

# Build the service image and load it into the cluster
build:
    podman build -q -t "{{image}}" -f "{{root}}/apps/Containerfile" "{{root}}"
    rm -f "{{lab}}/apps.tar" # podman save refuses to overwrite an existing archive
    podman save -o "{{lab}}/apps.tar" "{{image}}"
    kind load image-archive "{{lab}}/apps.tar" --name "{{cluster}}"
    go build -o "{{root}}/bin/probe" "{{root}}/tools/probe"

# Generate the disposable baseline PKI (RSA) into .lab/pki
pki:
    "{{exp01}}/pki/generate.sh" "{{pki}}"

# Deploy experiment 01: certificates, trust anchor and both services
deploy: pki
    kubectl apply -f "{{exp01}}/manifests/workloads.yaml"
    kubectl -n crypto-lab create secret tls frontend-tls --cert="{{pki}}/frontend.crt" --key="{{pki}}/frontend.key" --dry-run=client -o yaml | kubectl apply -f -
    kubectl -n crypto-lab create secret tls backend-tls --cert="{{pki}}/backend.crt" --key="{{pki}}/backend.key" --dry-run=client -o yaml | kubectl apply -f -
    kubectl -n crypto-lab create configmap lab-ca --from-file=ca.crt="{{pki}}/ca.crt" --dry-run=client -o yaml | kubectl apply -f -
    kubectl -n crypto-lab rollout status deployment/backend deployment/frontend --timeout=120s

# Cluster, image, PKI and workloads in one step
up: cluster-up build deploy

# Positive and negative checks against the running baseline
verify:
    "{{exp01}}/verify.sh" "{{pki}}"

# Run the traffic probe, e.g. `just probe 60` or `just probe 0` (until Ctrl-C)
probe count="30" out=(lab / "probe.jsonl"):
    "{{root}}/bin/probe" -url https://localhost:8443/ -ca "{{pki}}/ca.crt" -count {{count}} -out "{{out}}"

# Experiment 02, node level: search the node filesystem for certificates and keys (needs go and yq v4)
inventory-node out=(lab / "inventory"): _inventory-tool
    mkdir -p "{{out}}"
    podman exec -i "{{cluster}}-control-plane" sh -s < "{{root}}/tools/inventory/collect-node.sh" > "{{lab}}/inventory/node.raw"
    just _inventory-compare node node-filesystem node "{{out}}"
    podman exec "{{cluster}}-control-plane" kubeadm certs check-expiration > "{{out}}/kubeadm-check-expiration.txt" 2>/dev/null

# Experiment 02, API level: read ConfigMaps, Secrets, the JWKS and pod specs under two RBAC tiers
inventory-api out=(lab / "inventory"): _inventory-tool
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p "{{out}}"
    kubectl apply -f "{{exp02}}/rbac.yaml" >/dev/null
    trap 'kubectl delete -f "{{exp02}}/rbac.yaml" >/dev/null' EXIT
    "{{root}}/tools/inventory/collect-api.sh" inventory-read "{{out}}/api-workloads.json" > "{{lab}}/inventory/api-read.raw"
    "{{root}}/tools/inventory/collect-api.sh" inventory-secrets /dev/null > "{{lab}}/inventory/api-secrets.raw"
    just _inventory-compare api-read kubernetes-api-read api "{{out}}"
    just _inventory-compare api-secrets kubernetes-api-read-secrets api "{{out}}"

# Experiment 02, network level: TLS handshakes from the host, from a pod and from the node's loopback
inventory-network out=(lab / "inventory"): _inventory-tool
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p "{{out}}"
    inv="{{root}}/bin/inventory"
    # 1. From the host: only the ports podman publishes.
    targets=$(podman port "{{cluster}}-control-plane" | sed -E 's/.*-> //')
    "$inv" scan -enumerate $targets > "{{lab}}/inventory/network-host.raw"
    just _inventory-compare network-host tls-scan-host network "{{out}}"
    # 2. From a pod: every port on the node, pod and service addresses. The
    #    address list comes from the API; the pod itself has no API access.
    ips=$(kubectl get nodes,pods,services -A -o json | jq -r '[.items[] | (.status.addresses[]? | select(.type=="InternalIP") | .address), .status.podIP, .spec.clusterIP] | map(select(. != null and . != "None")) | unique | .[]')
    printf 'FROM scratch\nCOPY inventory /inventory\nUSER 65532:65532\nENTRYPOINT ["/inventory"]\n' > "{{lab}}/inventory/Containerfile"
    cp -f "$inv" "{{lab}}/inventory/inventory"
    podman build -q -t "{{scan_image}}" -f "{{lab}}/inventory/Containerfile" "{{lab}}/inventory" >/dev/null
    rm -f "{{lab}}/inventory/scan.tar"
    podman save -q -o "{{lab}}/inventory/scan.tar" "{{scan_image}}"
    kind load image-archive "{{lab}}/inventory/scan.tar" --name "{{cluster}}" >/dev/null
    kubectl -n default delete pod inventory-scan --ignore-not-found >/dev/null
    trap 'kubectl -n default delete pod inventory-scan --ignore-not-found >/dev/null' EXIT
    kubectl -n default run inventory-scan --image="{{scan_image}}" --image-pull-policy=Never --restart=Never \
      --overrides='{"spec":{"automountServiceAccountToken":false}}' -- scan -enumerate $ips >/dev/null
    kubectl -n default wait pod/inventory-scan --for=jsonpath='{.status.phase}'=Succeeded --timeout=900s >/dev/null
    kubectl -n default logs inventory-scan > "{{lab}}/inventory/network-pod.raw"
    just _inventory-compare network-pod tls-scan-pod network "{{out}}"
    # 3. From the node's own loopback. This needs node access and is scored there.
    podman cp "$inv" "{{cluster}}-control-plane:/tmp/inventory"
    podman exec "{{cluster}}-control-plane" /tmp/inventory scan -enumerate 127.0.0.1 > "{{lab}}/inventory/node-loopback.raw"
    podman exec "{{cluster}}-control-plane" rm -f /tmp/inventory
    just _inventory-compare node-loopback tls-scan-node-loopback node "{{out}}"

# Experiment 02, artefact level: the application image, its binaries and the source, offline (needs trivy)
inventory-artefact out=(lab / "inventory"): _inventory-tool
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p "{{out}}"
    work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
    mkdir "$work/image" "$work/rootfs"
    tar -xf "{{lab}}/apps.tar" -C "$work/image"
    jq -r '.[0].Layers[]' "$work/image/manifest.json" | while read -r layer; do tar -xf "$work/image/$layer" -C "$work/rootfs"; done
    (cd "$work/rootfs" && sh "{{root}}/tools/inventory/collect-node.sh" .) > "{{lab}}/inventory/artefact.raw"
    just _inventory-compare artefact image-filesystem artefact "{{out}}"
    {
      echo "# files in the image"; (cd "$work/rootfs" && find . -type f)
      echo; echo "# go version -m"; (cd "$work/rootfs" && go version -m frontend backend)
      echo; echo "# crypto packages linked into the services (go list -deps)"; (cd "{{root}}" && go list -deps ./apps/... | grep '^crypto/' | grep -v internal)
      echo; echo "# lines in the source that touch crypto/tls or crypto/x509"; (cd "{{root}}" && grep -n 'tls\.\|x509\.' apps/*/main.go)
    } > "{{out}}/artefact-report.txt"
    trivy image --quiet --input "{{lab}}/apps.tar" --format cyclonedx --output "{{out}}/artefact-sbom.cdx.json"

# Experiment 02: run cbomkit-theia on the image and inside the node, for comparison (downloads and builds it on first use)
inventory-theia out=(lab / "inventory"):
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p "{{out}}"
    theia="{{root}}/bin/cbomkit-theia"
    [[ -x "$theia" ]] || GOBIN="{{root}}/bin" go install github.com/cbomkit/cbomkit-theia@{{theia_version}}
    "$theia" image "{{lab}}/apps.tar" > "{{out}}/theia-image.cdx.json" 2>/dev/null
    podman cp "$theia" "{{cluster}}-control-plane:/tmp/theia"
    trap 'podman exec "{{cluster}}-control-plane" rm -f /tmp/theia' EXIT
    for dir in /etc/kubernetes /var/lib/kubelet; do
      podman exec "{{cluster}}-control-plane" /tmp/theia dir "$dir" > "{{out}}/theia-node${dir//\//-}.cdx.json" 2>/dev/null
    done
    jq -r '[input_filename, ([.components[]? | select(.cryptoProperties.assetType == "certificate")] | length), ([.components[]? | select(.cryptoProperties.assetType == "certificate") | .cryptoProperties.certificateProperties | .subjectName + "|" + .issuerName + "|" + .notValidBefore] | unique | length)] | @tsv' "{{out}}"/theia-*.cdx.json

# Experiment 02: merge all levels, export a CycloneDX 1.6 CBOM and validate it (needs python jsonschema)
inventory-merge out=(lab / "inventory"): _inventory-tool
    #!/usr/bin/env bash
    set -euo pipefail
    cd "{{out}}"
    "{{root}}/bin/inventory" merge -reference "{{lab}}/inventory/reference.json" network-host-observations.json network-pod-observations.json \
      api-read-observations.json api-secrets-observations.json node-observations.json node-loopback-observations.json artefact-observations.json \
      > merged-inventory.json 2> certificate-matrix.md
    cat certificate-matrix.md
    "{{root}}/bin/inventory" cbom -merged merged-inventory.json > cbom.cdx.json
    schema="{{lab}}/inventory/schema"; mkdir -p "$schema"
    for f in bom-1.6.schema.json spdx.schema.json jsf-0.82.schema.json; do
      [[ -f "$schema/$f" ]] || curl -fsSLo "$schema/$f" "https://raw.githubusercontent.com/CycloneDX/specification/{{cyclonedx_tag}}/schema/$f"
    done
    echo "{{cyclonedx_schema_sha256}}  $schema/bom-1.6.schema.json" | sha256sum --check --quiet
    "{{root}}/tools/inventory/validate-cbom.py" "$schema" cbom.cdx.json

# Experiment 02: every level, then merge and check (the network level takes a few minutes)
inventory out=(lab / "inventory"):
    just inventory-node "{{out}}"
    just inventory-api "{{out}}"
    just inventory-network "{{out}}"
    just inventory-artefact "{{out}}"
    just inventory-merge "{{out}}"
    just inventory-check "{{out}}"

_inventory-tool:
    mkdir -p "{{lab}}/inventory" "{{root}}/bin"
    cd "{{root}}" && CGO_ENABLED=0 go build -trimpath -o bin/inventory ./tools/inventory
    yq -o=json "{{exp01}}/inventory.yaml" > "{{lab}}/inventory/reference.json"

_inventory-compare name collector level out:
    "{{root}}/bin/inventory" normalize -collector {{collector}} -level {{level}} < "{{lab}}/inventory/{{name}}.raw" > "{{out}}/{{name}}-observations.json"
    "{{root}}/bin/inventory" compare -reference "{{lab}}/inventory/reference.json" -observations "{{out}}/{{name}}-observations.json" > "{{out}}/{{name}}-coverage.json"

# Experiment 02: fail if any inventory output contains a private key or a token
inventory-check dir=(root / "results/02-inventory"):
    @if grep -rlE 'PRIVATE KEY|eyJ[A-Za-z0-9_-]{10,}\.eyJ|client-key-data|LS0tLS1CRUdJTi' "{{dir}}"; then echo "secret material found in {{dir}}" >&2; exit 1; else echo "no private keys or tokens in {{dir}}"; fi

# Remove the cluster and all generated lab state, including private keys
down: cluster-down
    rm -rf "{{lab}}"

# Re-export docs/diagrams/*.drawio to PNG (needs the drawio desktop CLI and the Inter and JetBrains Mono fonts)
diagrams:
    cd "{{root}}/docs/diagrams" && for f in *.drawio; do drawio --export --format png --scale 2 --border 24 --output "${f%.drawio}.png" "$f"; done
