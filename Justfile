# Crypto Agility Lab task runner. `just` lists the recipes.
set shell := ["bash", "-euo", "pipefail", "-c"]

root := justfile_directory()
lab := root / ".lab"
pki := lab / "pki"
exp01 := root / "experiments/01-dependencies"

# Pinned versions.
kind_version := "v0.33.0"
kind_sha256 := "aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d" # kind-linux-amd64
node_image := "kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0"

cluster := "crypto-lab"
image := "localhost/crypto-lab-apps:01"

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

# Remove the cluster and all generated lab state, including private keys
down: cluster-down
    rm -rf "{{lab}}"

# Re-export docs/diagrams/*.drawio to PNG (needs the drawio desktop CLI and the Inter and JetBrains Mono fonts)
diagrams:
    cd "{{root}}/docs/diagrams" && for f in *.drawio; do drawio --export --format png --scale 2 --border 24 --output "${f%.drawio}.png" "$f"; done
