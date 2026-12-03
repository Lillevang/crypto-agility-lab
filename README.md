# Crypto Agility Lab

A reproducible local lab for studying how organisations discover, manage and
replace cryptographic dependencies. It accompanies the article series
*Crypto-agility in practice*.

The lab is educational. It is not a production security architecture, and a
successful migration here says nothing about production readiness or
compliance.

## Experiments

| # | Question | Status |
|---|----------|--------|
| [01](experiments/01-dependencies/) | Can we identify where an algorithm is used and what replacing it would entail? | baseline implemented |
| 02–07 | Inventory automation, platform abstraction, trust rotation, identity, post-quantum, fire drill | planned |

The experiment 01 baseline:

![Lab architecture: a probe on the host calls the frontend over TLS 1.3, which calls the backend over TLS 1.3. Both services present RSA-2048 certificates signed by one RSA-4096 root](docs/diagrams/01-lab-architecture.png)

## Prerequisites

Developed and verified on Fedora 44 (x86_64) with rootless podman. Other
platforms are untested.

| Tool | Version used | Purpose |
|------|--------------|---------|
| podman | 5.8.9 (rootless, cgroup v2) | container runtime for kind |
| just | 1.59.0 | task runner |
| kubectl | 1.35.3 | cluster access |
| go | 1.26.2 | builds the traffic probe |
| openssl | 3.5.9 | lab PKI and handshake checks |
| curl, jq | 8.18.0, 1.8.1 | verification |

`just tools` downloads a checksum-verified [kind](https://kind.sigs.k8s.io/)
v0.33.0 binary into `./bin`. Nothing is installed system-wide and
`~/.kube/config` is not modified; the lab uses `.lab/kubeconfig`.

Creating the cluster pulls container images, so the first run needs network
access. Disconnected operation has not been tested.

## Quick start

```sh
just up        # cluster, image, PKI, workloads
just verify    # positive and negative checks
just probe 30  # 30 requests, one fresh TLS handshake each
just down      # delete the cluster and all generated keys
```

`just` on its own lists every recipe.

## Layout

```text
Justfile        task runner; pinned versions live here
infra/          local cluster configuration
apps/           the two demonstration services (Go, standard library only)
internal/       code shared by the services and the probe
tools/probe/    traffic probe recording availability and negotiated TLS
experiments/    one directory per experiment
results/        sanitised evidence from executed runs
docs/diagrams/  drawio sources and exported PNGs; `just diagrams` re-exports
```

All generated state (kubeconfig, private keys, certificates) lives in `.lab/`
and is gitignored. The keys are disposable and must not be reused elsewhere
