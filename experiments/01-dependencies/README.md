# Experiment 01: How quickly could you replace RSA?

**Status:** baseline implemented and verified on 2026-11-30. The manual
inventory is a first pass. No migration has been attempted; that is the job of
later experiments.

## 1. Question and hypothesis

**Question.** In a deliberately small environment, can we say where RSA is
used and what replacing it would entail?

**Hypothesis.** Even with two services and one CA that we created ourselves,
most RSA usage will sit outside the parts we wrote, and some dependencies will
have no clear owner.

## 2. Prerequisites and initial state

Tools and versions are listed in the [repository README](../../README.md).
The starting point is no cluster and no `.lab/` directory.

What gets built:

![Lab architecture: a probe on the host calls the frontend over TLS 1.3, which calls the backend over TLS 1.3. Both services present RSA-2048 certificates signed by one RSA-4096 root; the probe and the frontend each hold a hand-copied ca.crt](../../docs/diagrams/01-lab-architecture.png)

- Both services are small Go programs using only the standard library. Each
  terminates TLS itself and reads its certificate and key once at startup.
- Certificates are created by [`pki/generate.sh`](pki/generate.sh) and loaded
  into the cluster as Secrets by hand (`just deploy`). There is no
  cert-manager, ingress, mesh or mTLS. This is the unmanaged "before" state.
- The frontend calls the backend on every request and reports the TLS
  parameters of that hop in its response, so the internal hop is visible from
  outside.

## 3. Reproduction

```sh
just up          # create cluster, build image, generate PKI, deploy
just verify      # 4 positive and 4 negative checks, exit 0 when all hold
just probe 30    # 30 requests, 1 per second, fresh handshake each
```

Expected: `just verify` prints eight `ok` lines; `just probe` reports
`"failed": 0` and one entry under `negotiated`.

The first `just up` pulls two large images (the kind node image alone is about 900 MB unpacked).

## 4. Baseline measurements

Probe run of 30 requests over 29 s
([`baseline-probe.jsonl`](../../results/01-dependencies/baseline-probe.jsonl)):

| Measure | Result |
|---------|--------|
| Requests succeeded | 30 of 30 |
| Handshake failures / verification failures | 0 / 0 |
| Handshake latency, p50 / p95 / max | 2.7 / 3.4 / 3.6 ms |

Negotiated on **both** hops, in all 30 requests:

| Aspect | Observed |
|--------|----------|
| Protocol | TLS 1.3 |
| Key exchange | X25519MLKEM768 |
| Record protection | TLS_AES_128_GCM_SHA256 |
| Leaf certificate | RSA-2048, signed SHA256-RSA |
| Trust anchor | RSA-4096, self-signed SHA256-RSA |
| Handshake signature (external hop, via `openssl s_client`) | rsa_pss_rsae_sha256 |

The latency figures are loopback numbers from one laptop under no load. They
show the probe works; they are not a benchmark.

## 5. The change being introduced

None. This experiment establishes the baseline and the inventory.

## 6. Verification tests

[`verify.sh`](verify.sh), output in
[`baseline-verify.txt`](../../results/01-dependencies/baseline-verify.txt):

| Test | Expectation | Result |
|------|-------------|--------|
| Client trusting the lab CA gets HTTP 200 | succeeds | ok |
| Frontend-to-backend TLS hop | succeeds | ok |
| TLS 1.3 handshake offering only RSA-PSS signatures | succeeds | ok |
| TLS 1.2 with ECDHE key exchange | succeeds | ok |
| Client without the lab CA | rejects certificate | ok |
| Request under a hostname not in the certificate | rejected | ok |
| Client offering only ECDSA signature algorithms | handshake fails | ok |
| TLS 1.2 with static RSA key exchange | refused by server | ok |

The probe without `-ca` also fails as intended and classifies the error as
`tls_verify`.

## 7. Results

The full inventory is in [`inventory.yaml`](inventory.yaml): 19 dependencies,
each with purpose, algorithm, evidence type, owner and replacement path.

### Where RSA is

Of 19 dependencies, **12 would have to change** if RSA were disallowed, 6 would
not and 1 (registry transport) was not inspected.

| Area | RSA-dependent entries | What they are |
|------|-----------------------|---------------|
| Workloads we built | 5 (W-01 to W-05) | 2 service certificates, 1 root CA, the copies of that root, the handshake signature |
| Platform we did not configure | 7 (P-01 to P-07) | cluster CA, API server, etcd, front-proxy, kubelet, admin kubeconfig, ServiceAccount token signing |

Counted as certificates: the lab created 3. The platform created 17 more, all
RSA-2048: 15 from kubeadm (three CAs, the certificates they sign, and five
client certificates embedded in kubeconfig files) and 2 that the kubelet
generates for itself (a serving certificate and a one-off CA). On top of that
comes an RS256 token signing key. None of it was asked for. The first pass on
2026-11-30 counted 12; a recount on 2026-12-03 found the kubeconfig client
certificates for the scheduler, controller manager, kubelet and super-admin,
and the kubelet's CA. The hypothesis holds for this
environment: most RSA usage is in the platform's defaults.

![Certificates the lab created (3) compared with what the platform created (17 certificates and 1 token signing key)](../../docs/diagrams/03-built-vs-platform.png)

### Where RSA is not

- **Key exchange is already hybrid post-quantum.** Both hops negotiated
  X25519MLKEM768. Nobody configured that; it is the Go 1.26 default, and
  OpenSSL 3.5 on the host selected it too. The server still accepts plain
  X25519 or P-256 from a client that offers nothing else.
- **Record protection is AES-GCM**, unaffected by an RSA decision.
- Static RSA key exchange is refused, so RSA is used here for authentication
  only: certificate signatures, handshake signatures and token signatures.

So "replace RSA" in this lab means replacing certificates, trust anchors and a
token signing key. Recorded sessions could not be decrypted through an RSA
break, since RSA protects no session key here. Forged certificates would still
allow impersonation and active interception of new connections.

![The six cryptographic roles in the lab. Authentication (certificate public key, certificate signature, handshake signature, token signature) uses RSA in all four; confidentiality (key exchange, record protection) uses none](../../docs/diagrams/02-rsa-by-role.png)

### Ownership gaps

Four entries have no clear owner:

- **W-03, the root CA.** Its private key is an unencrypted file on whichever
  machine ran `just pki`.
- **W-04, trust distribution.** Each consumer holds its own copy of the root
  and there is no list of consumers.
- **W-06 and W-07, key exchange and cipher selection.** These are library
  defaults. They are good defaults today, but nobody decided on them and a Go
  upgrade can change them.

![All 19 inventory entries grouped by owner: application team 4, platform team 9, nobody 4, outside the lab 2](../../docs/diagrams/04-ownership-map.png)

### What replacing RSA would entail (estimate, not measured)

Workloads: generate a new root, add it to every trust copy, restart the
frontend, reissue two leaf certificates, update two Secrets, restart both
pods, remove the old root, restart the frontend again. All manual, four pod
restarts in three rounds (frontend three times, backend once), and the
ordering matters: deploying a reissued leaf before the new root is distributed
breaks the hop. The procedure trusts both roots for a while, which suits a
planned migration and not a case where the old root must be distrusted at once.

Platform: no in-place path was tested. The inferred simple path is recreating
the cluster with a different kubeadm key algorithm, which in a real
environment is a migration project of its own.

One compatibility fact is measured: a client that offers only ECDSA signature
algorithms cannot connect today. The mirror case, an RSA-only client after a
switch to ECDSA, is therefore a real risk, and the server has no record of
which clients exist.

![The eight workload migration steps in order, with four pod restarts in three rounds and the ordering trap marked on steps 5 and 6. Estimate, not measured](../../docs/diagrams/05-workload-migration-steps.png)

### Environment

| Item | Value |
|------|-------|
| Host | Fedora 44, kernel 7.3.4, AMD Ryzen AI 9 HX 370, rootless podman 5.8.9 |
| kind / node image | v0.33.0 / kindest/node v1.35.8 (digest pinned in the Justfile) |
| Kubernetes | server v1.35.8, kubectl v1.35.3 |
| Services and probe | Go 1.26.2, standard library only |
| Host TLS tools | OpenSSL 3.5.9, curl 8.18.0 |

### Limitations and blind spots

- Single-node cluster on one machine; one run of 30 requests.
- The inventory was compiled by the person who built the lab. It lists what
  they thought to look at.
- The handshake signature on the internal hop is inferred; Go does not expose
  it.
- Not inspected: certificate rotation, the contents of the
  node image (containerd, CNI, CoreDNS), registry transport, session
  resumption, host-side storage encryption.
- Image signatures are not verified anywhere.
- TLS private keys sit unencrypted in etcd (P-08); the cluster has no
  encryption-at-rest configuration.
- Every pod receives an RS256 ServiceAccount token it does not use.
- Replacement paths marked "not tested" in the inventory are read from
  documentation, not demonstrated.

## 8. Cleanup

```sh
just down    # deletes the cluster and .lab/, including all private keys
```

`just cluster-down` removes only the cluster and keeps the generated PKI.

## 9. Operational implications and remaining manual work

- An algorithm name is too coarse a question. The useful breakdown is by
  role: certificate key, certificate signature, handshake signature, key
  exchange, record protection, token signature. Here RSA occupies only the
  authentication roles.
- The inventory took an operator with full access a sequence of ad hoc
  commands, including `podman exec` into the node. None of it is repeatable
  yet. Experiment 02 asks how much can be discovered automatically and will
  be compared against this list.
- Every step of a workload migration is manual and requires restarts.
  Experiments 03 and 04 measure that instead of estimating it.

Still to do within this experiment:

- Assign real owners or confirm the gaps with whoever adopts the lab.
- Add PostgreSQL and an identity provider when a later question needs them;
  each will add inventory entries.
