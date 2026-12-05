# Experiment 02: You can't migrate what you can't see

**Status:** implemented and run once, on 2026-12-05. Results are in section 7
and in [`results/02-inventory/`](../../results/02-inventory/).

```sh
just up                               # the experiment 01 lab, unchanged
just inventory results/02-inventory   # all four levels, merge, CBOM, secrets check (about 4 minutes)
just inventory-theia results/02-inventory   # optional comparison with cbomkit-theia
```

Host prerequisites beyond experiment 01: `go`, `jq`, `yq` v4, `trivy`, and
python with `jsonschema` 4.18 or newer. Each level also has its own recipe
(`inventory-node`, `-api`, `-network`, `-artefact`, `-merge`, `-check`).

## 1. Question and hypothesis

**Question.** How much of the experiment 01 inventory can existing tools
discover automatically, how much access do they need to do it, and how much
work is left when they have finished?

**Hypothesis.** With enough access, existing tools find every certificate and
key in the lab, including the ones the manual pass missed. Finding an asset is
not the same as understanding it: what uses it, who owns it and what replacing
it takes will mostly still need a person. Coverage drops sharply when the
scanner only sees the network.

The test is what existing tooling can discover **without knowledge specific
to this environment and without extra organisational metadata**. A collector
that only works because it was told where to look does not count as discovery.

Predictions that can be checked:

| Prediction | How it is checked |
|------------|-------------------|
| From the network alone, a scanner sees 2 of the 20 certificates directly (frontend, API server) plus their issuers | certificate coverage at the network level |
| With node access, tools find all 20 certificates | certificate coverage at the node level |
| Trust anchor copies (W-04) are found where they sit in a ConfigMap, but not as "the same root, held by these consumers" without deduplication and extra work | occurrences per fingerprint, consumers field |
| Whether encryption at rest is configured (P-08) can be read from configuration at the node level and not below it | per-level status for P-08 |
| Library defaults (W-06, W-07) show up as negotiated values in a handshake, but nothing reports that they were never chosen | field completeness for those entries |
| Owner stays empty unless it is read from labels or annotations, and those say who is named, not who is accountable | field completeness for owner |

A handshake shows what two particular implementations negotiated. It does not
show everything a server supports, so "negotiated" and "supported" are
recorded separately.

## 2. Prerequisites and initial state

The lab exactly as experiment 01 leaves it (`just up`, `just verify`). No
PostgreSQL, no identity provider, no cert-manager: the comparison only means
something against the system that was inventoried by hand.

The reference is [`../01-dependencies/inventory.yaml`](../01-dependencies/inventory.yaml):
19 dependencies, 12 of them tied to RSA, and 20 certificates (3 created by the
lab, 17 by the platform).

**The manual inventory is a reference, not ground truth.** Experiment 01
already showed it was incomplete. Something a tool finds that the reference
does not have gets investigated; it is not written off as a false positive.

### Step 0: complete the reference first

- **A machine-readable certificate list.** The 20 certificates exist as a
  table in the article and as prose in the README, not as data. Add them to
  the inventory with stable identifiers: SHA-256 fingerprint, subject, issuer,
  key type, lifetime, creator and every location where the certificate is held.
- **Four fields the inventory lacks:** origin (what created it), consumers
  (who relies on it), criticality (what a forged or lost one allows) and
  migration readiness (has a replacement been tried). Fill them in by hand
  for all 19 entries. Where the answer is unknown, record that.

## 3. Method

### Rules for the measurement

- **Assets and occurrences are counted separately.** One CA certificate copied
  into twenty trust stores is one asset and twenty places that have to change.
  Certificates are deduplicated by SHA-256 fingerprint and every location is
  kept.
- **Discovery and understanding are measured separately.** Discovery coverage
  is whether an asset was found. Inventory completeness is how many of its
  fields a tool could fill. A tool that finds every certificate and says
  nothing about what uses them has not solved the inventory problem.
- **Access levels stay independent.** Each level is run and scored using only
  what that level can see. Nothing learned through node access is allowed to
  improve the result attributed to a network scan.
- **Unknown, absent and inaccessible are different results.** A collector that
  could not inspect something must not report the same as one that inspected
  it and found no cryptography.

### Access levels

| Level | What the collector can do | Stands in for |
|-------|---------------------------|---------------|
| Network | connect to exposed ports from the host | an external scan, a security team without cluster access |
| API | use the Kubernetes API with a stated set of permissions | a platform team's tooling |
| Node | read the node filesystem | the cluster operator |
| Artefact | the container image, binaries and source, offline | a build pipeline |

The API level is not one thing. Listing ConfigMaps, reading Secrets and
creating pods are separate permissions, and the last two are highly
privileged. Each collector documents the exact permissions it needs and
whether those permissions give it access to private key material, even though
it never exports any.

### Collectors

Existing tools first. The tools below are candidates. Their versions and what
they can actually do are confirmed when each collector is built, and a tool
that does not do what is assumed here is reported as such.

| Collector | Level | Candidate tools | Expected to find |
|-----------|-------|-----------------|------------------|
| TLS endpoints, from the host | Network | the lab's own probe, `openssl s_client`, testssl.sh, nmap `ssl-enum-ciphers` | frontend and API server certificates, supported and negotiated protocol versions, cipher suites and groups |
| TLS endpoints, from a pod | API (create pods) | same tools in a Job | backend, etcd and kubelet endpoints |
| Kubernetes API objects | API (read) | `kubectl` and `jq` | TLS Secrets (certificate part only), ConfigMaps containing certificates, the ServiceAccount JWKS, pods with a mounted token |
| Node filesystem | Node | `kubeadm certs check-expiration`, a search for PEM and kubeconfig files with `openssl x509`, cbomkit-theia `dir` | every certificate on disk, including the kubelet's; API server flags such as encryption at rest |
| Image, binaries and source | Artefact | `trivy` (SBOM), `go version -m`, cbomkit-theia `image`, one existing source scanner if a practical one exists | Go version, crypto libraries, certificates or keys baked into the image, TLS settings left at library defaults |

Notes on the candidates, from a first look on 2026-12-03:

- `trivy` 0.76.2 and `nmap` 7.92 are installed on the lab host. testssl.sh,
  syft and the CycloneDX CLI are not.
- cbomkit-theia (PQCA, formerly IBM) scans directories and container images
  for certificates and keys and writes a CycloneDX 1.6 CBOM. It does not scan
  source code.
- testssl.sh has added hybrid ML-KEM groups; which release reports them in
  JSON output is not confirmed. nmap 7.92 predates these groups and is
  expected to miss them, which would be a finding.

### Implementation choices

| Choice | Decision |
|--------|----------|
| Internal model | Keep the lab's own inventory model. CBOM is an export, not the working format, until it is clear the format carries what the inventory needs. |
| CycloneDX version | 1.6, to match the existing tooling. |
| Language | Shell to invoke collectors. Go for normalising, merging and comparing. |
| Storage | JSON and YAML files. No database. |
| Execution | `just` recipes, one per collector. |
| Source scanning | Use an existing scanner if one is practical. Do not build one. |
| Planted certificate | Not in this experiment. The natural gaps from experiment 01 are enough; a deliberately hidden dependency belongs to experiment 07. |

This is a set of scripts, existing tools and one small Go utility. It is not
the start of a discovery product. If a collector needs more than a short
script around an existing tool, that is recorded as a gap in the tooling.

### Output

- One merged inventory in the lab's model. Every item keeps its provenance:
  which collector found it, at which access level, at which location, and
  whether the evidence is observed, declared or inferred.
- A CycloneDX 1.6 CBOM export, validated against the schema, with a note on
  what the inventory holds that the format could not express.
- A coverage report against the reference.

### Secrets and sensitivity

The collectors read Secrets and kubeconfig files that contain private keys
and tokens. No output file may contain them. Certificates are parsed and only
public fields are kept; private keys are never written, hashed or counted
beyond "present".

The inventory is itself sensitive in a real organisation. It lists internal
endpoints, trust hierarchies, weak spots and the most valuable keys. The lab's
results are publishable only because every key in them is disposable.

## 4. Baseline measurements

The baseline is the manual inventory from experiment 01, including its
history: the first manual pass counted 12 platform certificates and a recount
found 17.

One observation already made on the running lab (2026-12-03): the built-in
`kubeadm certs check-expiration` lists 14 of the 17 platform certificates in
a single command. It does not list the kubelet's client certificate, its
serving certificate or the CA the kubelet generates for it. So a tool that
ships with the platform beat the first manual count, and still missed three.
Recorded on 2026-12-05 in
[`kubeadm-check-expiration.txt`](../../results/02-inventory/kubeadm-check-expiration.txt).

## 5. The change being introduced

No lasting change to the lab. This experiment adds tooling under `tools/` and
results under `results/02-inventory/`. While it runs it creates two
ClusterRoles with their bindings and one scan pod, and copies a scanner
binary into the node; all of these are removed again by the recipes.

## 6. Verification tests

Positive:

- Every collector runs from a clean `just up` with one command.
- The CBOM validates against the CycloneDX 1.6 schema.
- The coverage report reproduces from the committed results.
- The same certificate found at two locations appears as one asset with two
  occurrences.

Negative:

- No output file contains a private key, a ServiceAccount token or a
  kubeconfig credential (checked by a search over `results/02-inventory/`).
- With the lab down, every collector that needs a running cluster fails
  loudly instead of writing an empty inventory that looks like "no
  cryptography found". The artefact collectors work offline and must still
  succeed.
- A collector run without the permission it needs reports "inaccessible", not
  "absent".

## 7. Results

One run on 2026-12-05. Environment: kind v0.33.0 on rootless Podman,
Kubernetes v1.35.8, Go 1.26.2, OpenSSL 3.5.9, yq v4.53.3, trivy 0.76.2,
nmap 7.92, cbomkit-theia v1.1.2, CycloneDX schema 1.6.1. The cluster had been
up for about two days.

### Certificates per access level

| Collector | Level | Needs | Reference certificates found | Not in the reference | Time |
|-----------|-------|-------|------------------------------|----------------------|------|
| TLS scan from the host | Network | reach 2 published ports | 2 of 20 | 0 | under 1 s |
| TLS scan from a pod | Network | permission to create a pod; an address list | 7 of 20 | 0 | about 3.5 min |
| Kubernetes API, read tier | API | get/list ConfigMaps and pods, the JWKS URL | 3 of 20 | 0 | under 1 s |
| Kubernetes API, with Secrets | API | the above plus get/list Secrets | 5 of 20 | 0 | under 1 s |
| Node filesystem search | Node | root on the node | 20 of 20 | 163 | about 4 s |
| TLS scan of the node's loopback | Node | a shell on the node | 5 of 20 | 4 | a few seconds |
| Image filesystem search | Artefact | the image archive | 0 of 20 | 0 | under 1 s |

Which certificate each collector found is in
[`certificate-matrix.md`](../../results/02-inventory/certificate-matrix.md).
Merged and deduplicated by fingerprint, the collectors found 187 unique
certificates: the 20 in the reference and 167 that are not.

The 167 that the manual inventory does not have:

- **163 public web CA roots.** The node image ships a Mozilla bundle of 150,
  and the container images on the node carry their own copies in three
  versions (140, 142 and 150 roots). 119 are RSA, 44 ECDSA, 5 are expired.
  Whether anything on the node uses these bundles was not determined.
- **4 certificates that exist only in memory.** The controller manager
  (port 10257) and the scheduler (port 10259) each serve a self-signed
  certificate with its own one-off CA, RSA-2048, valid one year, generated
  at start-up. They are not on disk, so the file search could not find them,
  and they listen on the loopback only, so no scan from outside the node
  reaches them. The lab therefore has at least 24 certificates, not 20.

### Findings per level

**Network.** From the host a scanner sees what is published: the frontend
and the API server, leaf certificates only. Neither server sends its root.
From a pod it also reaches the backend, etcd (server and peer) and the
kubelet, 7 certificates. The pod scan found 21 open ports on 10 addresses;
10 completed a TLS handshake and 11 did not (DNS, metrics and health ports
that speak plaintext).

This is the only level that sees what is negotiated. All 18 endpoint
observations negotiated TLS 1.3, TLS_AES_128_GCM_SHA256 and X25519MLKEM768.
Offering one option per handshake separates supported from negotiated:

| Endpoint | TLS 1.3 groups accepted | TLS 1.2 suites accepted |
|----------|-------------------------|-------------------------|
| frontend, backend (Go 1.26.2) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521 | 5, including two CBC-SHA suites |
| API server, kubelet, controller manager, scheduler | X25519MLKEM768, X25519, P-256, P-384, P-521 | the same 5 |
| etcd | X25519MLKEM768, X25519, P-256, P-384, P-521 | none completed (see limitations) |

`nmap` 7.92 with `ssl-enum-ciphers` against the frontend lists the same five
TLS 1.2 suites and three TLS 1.3 suites, and reports the TLS 1.3 key exchange
as `ecdh_x25519`. It says nothing about the hybrid post-quantum group that
every modern client in the lab actually negotiates
([output](../../results/02-inventory/nmap-ssl-enum-ciphers-frontend.txt)).

**Kubernetes API.** The read tier found three CA certificates in ConfigMaps:
the lab root, the cluster CA (in `kube-root-ca.crt` in every namespace and
in `cluster-info`) and the front-proxy CA. Reading Secrets added the two
service certificates. The request for Secrets under the read tier was refused
and is recorded as inaccessible, not as empty. Nothing else the control plane
uses is an API object, so 15 of the 20 are out of reach of this level
whatever the permissions.

What this level has that the others lack is context:

- Pod specs link assets to workloads: the frontend pod mounts Secret
  `frontend-tls` and ConfigMap `lab-ca`, the backend pod mounts
  `backend-tls`. That is the consumers column, for in-cluster consumers.
- The JWKS endpoint gives the token signing key (RS256, RSA-2048). Its
  fingerprint equals that of `sa.pub` on the node, so the merge links the
  two as one key seen at two levels.
- The API server's pod spec is readable with pod read access. It has no
  `--encryption-provider-config` flag, which answers P-08 (no encryption at
  rest) as a verified absence. The prediction that this needed node access
  was wrong.
- The same pod specs name 25 certificate, key and CA file paths in the
  control plane's flags. That is declared evidence of certificates the API
  cannot show.
- No pod carries an owner, team or contact annotation.

The Secrets tier can read both services' private keys. The collector tests
for them and reports presence only.

**Node.** Described under increment 1 below. In addition, cbomkit-theia
v1.1.2 run inside the node on `/etc/kubernetes` and `/var/lib/kubelet` found
16 of the 20. It misses the four client certificates that are
base64-encoded inside kubeconfig files (administrator, super-admin,
controller manager, scheduler). It reports 34 certificate components for
those 16 certificates because it does not deduplicate. Run on `/` it did not
finish within the 5 minute limit it was given.

**Artefact.** The image holds two files, the two binaries. There are no
certificates, keys or CA bundles in it, which is a verified absence: the
search ran and found nothing. `go version -m` and trivy's SBOM both report
Go 1.26.2 and no third-party modules. `go list -deps` shows the crypto
packages linked in. Nothing at this level reports that the TLS settings are
library defaults: the source has one `tls.Config` and it sets only the trust
pool, and seeing that every other field is absent took a person reading it.
No source scanner was run; cbomkit-theia does not scan source. This level
ran with the cluster name pointed at a cluster that does not exist.

### Dependencies per access level

Scored by hand from the results above, for the 19 inventory entries plus
ownership. Network counts both scans; API counts both tiers.

| Dependency | Network | API | Node | Artefact |
|------------|---------|-----|------|----------|
| W-01 frontend certificate | discovered | discovered with Secrets; inaccessible without | discovered | absent (verified) |
| W-02 backend certificate | discovered from a pod; missed from the host | discovered with Secrets; inaccessible without | discovered | absent (verified) |
| W-03 lab root CA | missed (servers do not send it) | discovered | discovered | absent (verified) |
| W-04 trust anchor copies | missed | partial (in-cluster copy and its consumer; host copies unseen) | partial (copy located; consumer not identified) | missed |
| W-05 handshake signature | missed (not exposed by the scanner) | missed | missed | missed |
| W-06 key exchange | discovered (negotiated and supported) | missed | missed | missed |
| W-07 record protection | discovered | missed | missed | missed |
| W-08 TLS implementation | missed | missed | missed | discovered (Go version) |
| W-09 kubelet probes | not tested | not tested | not tested | not tested |
| P-01 cluster CA | missed | discovered | discovered | missed |
| P-02 API server certificate | discovered | missed | discovered | missed |
| P-03 etcd certificates (5) | partial (2, from a pod) | missed (file paths only) | discovered | missed |
| P-04 front-proxy (2) | missed | partial (CA only) | discovered | missed |
| P-05 kubelet certificates (3) | partial (2, from a pod) | missed | discovered | missed |
| P-06 kubeconfig client certificates (5) | missed | missed | discovered | missed |
| P-07 token signing key | missed | discovered (JWKS) | discovered (public key, key file, 7 tokens) | missed |
| P-08 no encryption at rest | missed | discovered (flag absent in pod spec) | not tested | missed |
| S-01 image and tool pinning | not tested | not tested | not tested | not tested |
| S-02 registry transport | not tested | not tested | not tested | not tested |
| Owner of any of the above | missed | missed (no annotations exist) | missed | missed |

### Inventory field completeness

| Field | Filled by a collector? |
|-------|------------------------|
| algorithm, key size, signature, validity | yes, every level that sees the certificate |
| location | yes, every occurrence |
| negotiated and supported TLS parameters | network level only |
| consumers | partly: pod mounts at the API level; a path at the node level; nothing for clients outside the cluster |
| origin | no. Subject names hint at kubeadm or the kubelet; nothing states it |
| purpose | no |
| owner | no |
| criticality | no |
| replacement path, migration readiness | no |
| "nobody chose this" (W-06, W-07) | no |

### Predictions against results

| Prediction | Result |
|------------|--------|
| 2 of 20 certificates from the network alone | held from the host (2). From a pod it is 7, which the prediction did not separate |
| all 20 with node access | held for the file search. But 4 further certificates exist that a file search cannot see |
| trust copies found, not connected to consumers | half wrong: the API level does connect the in-cluster copy to its consumer |
| encryption at rest readable at node level and not below | wrong: readable through the API with pod read access |
| library defaults visible as negotiated values, never as unchosen | held |
| owner stays empty | held; there were no labels or annotations to read either |

### CBOM export

The merged inventory exports to a CycloneDX 1.6 CBOM of 401 components
([`cbom.cdx.json`](../../results/02-inventory/cbom.cdx.json)) that validates
against the 1.6.1 schema. A deliberately broken copy fails validation.

What the format carried natively: certificates with subject, issuer,
validity, signature algorithm and public key references; algorithms; key
material; TLS as a protocol with version and cipher suite; one location per
occurrence.

What had to go into free-form `properties`, where no other tool will look
for it: owner, purpose, consumers, origin, criticality, migration readiness,
replacement path, the negotiated key exchange group, the split between
supported and negotiated, the access level an observation came from, and the
SHA-256 fingerprint. cbomkit-theia's own output has none of these.

### Verification actually run

- Deduplication: the cluster CA is one asset; the token signing key seen as
  a JWK and as a PEM file merges into one key.
- `just inventory-check` finds no private key or token in the results and
  fails on a planted private key marker.
- An unreachable node fails the node recipe and writes no inventory; empty
  collector output is refused as "inaccessible, not empty". A search that ran
  and found nothing (the image) is accepted and recorded as zero.
- The read tier's refused Secrets request is recorded as inaccessible.
- The artefact level runs without a cluster.
- The RBAC objects and the scan pod are gone after the run.
- `just verify` (experiment 01) still passes; the lab was not changed.

### Limitations

- One run, one single-node cluster.
- Only PEM is searched for. DER, PKCS#12 and Java keystores would be missed.
- The TLS scanner is about 120 lines of Go in this repository, because no
  installed tool reported hybrid groups; testssl.sh was not tried. By this
  experiment's own rule that is a gap in existing tooling.
- The scanner presents no client certificate. Endpoints that require one
  (etcd) complete a TLS 1.3 handshake before refusing the client but fail a
  TLS 1.2 handshake outright, so "no TLS 1.2 suite accepted" for etcd does
  not show that etcd refuses TLS 1.2.
- Each TLS 1.3 cipher suite could not be offered alone (a Go limitation), so
  supported TLS 1.3 suites come from nmap only.
- The pod scan's address list came from the API with administrator access.
  A pod without that would have to scan address ranges.
- The handshake signature (W-05) was observed with OpenSSL in experiment 01
  and not collected here.
- The manual effort of experiment 01 was not timed, so there is no
  time comparison beyond "seconds to minutes" against "an afternoon, twice".
- The hand-scored dependency table is a judgement, not a measurement.

### Increment 1 in detail: node filesystem

The collector ([`collect-node.sh`](../../tools/inventory/collect-node.sh)) is
`grep` over the whole node filesystem for PEM markers, including PEM that is
base64-encoded inside other files. It is not told where Kubernetes keeps
anything. It took about 4 seconds (timed once).

| Measure | Result |
|---------|--------|
| Reference certificates discovered | 20 of 20 |
| `kubeadm certs check-expiration`, same node | 14 of 20 (misses the three kubelet certificates and, by design, the three lab certificates) |
| Unique certificates found | 183 |
| Locations they were found at | 2640 |
| Certificates not in the reference | 163 |
| Files holding a private key (presence only) | 19 |
| ServiceAccount tokens on disk | 7, all RS256 |
| Bare public keys | 1 (`sa.pub`, RSA-2048, the verification half of P-07) |

What the 163 are: public web CA roots. The node image ships a Mozilla bundle
of 150, and the container images running on the node carry their own copies,
in three different versions (140, 142 and 150 roots). 13 roots exist only in
the older bundles; they include roots that expired in 2023. Of the 163, 119
are RSA and 44 ECDSA, and 5 are expired. Nothing in the manual inventory
mentions any of them. Whether any process on the node actually uses these
bundles was not determined, and the collector cannot tell.

Assets against occurrences: the cluster CA is one certificate at 13 locations
(its own file, 5 kubeconfig files and the token volume of 7 pods). The manual
inventory recorded it as one entry and its consumers field was filled in by
hand.

What the collector filled per certificate: subject, issuer, key type,
signature algorithm, validity, CA flag and every location. What it did not
fill: purpose, owner, consumers, origin, criticality, replacement path. A
location is a hint about consumers (a pod volume names a pod UID), not an
answer.

Permissions: root on the node. That access reads every private key and token
on it. The collector reports where private keys are and copies none of them;
from a token it copies only the header segment.

Verification actually run:

- Deduplication: the cluster CA appears once with 13 occurrences.
- `just inventory-check` finds no private key or token in the results, and
  fails when a private key marker is planted in a scratch directory.
- With an unreachable node the recipe fails and writes no inventory. With
  empty input the normaliser exits with "inaccessible, not empty".

Limitations and deviations from the plan:

- Only PEM is found. DER files, PKCS#12 and Java keystores would be missed;
  none are known to exist on the node, which is not the same as checked.
- Parsing is done by the Go tool, not `openssl x509`, since the tool has to
  deduplicate anyway.
- Certificates held only in etcd or in process memory are out of reach of a
  file search. P-08 (encryption at rest) was not checked by this collector.
- One run, one node.

## 8. Cleanup

Nothing beyond `just down`. A scan Job created in the cluster is removed by
its own recipe.

## 9. Operational implications

- **How much can existing tools discover?** Every certificate that is a file,
  given node access, in seconds, with `grep`. Not the certificates that live
  only in memory, and not the negotiated key exchange unless the tool is
  recent: nmap 7.92 does not report the hybrid group, and cbomkit-theia
  misses certificates embedded in kubeconfig files.
- **How much access do they need?** The complete certificate list needed
  root on the node, which is also access to every private key. Each lower
  level sees a different slice: 2 from outside, 7 from a pod, 3 to 5 through
  the API. No single level sees everything: the node search missed four
  in-memory certificates that only a scan from the node's loopback found,
  and only the network level sees what is negotiated.
- **How much work remains?** Every field that makes the list usable: purpose,
  owner, origin, criticality and replacement path were filled by no
  collector. Consumers were filled only for pods that mount an object.
- **Is a CBOM a useful exchange format?** For what was found, yes: it
  validates and other tools can read the certificates, keys, algorithms and
  protocols. For the operational inventory, no: everything a migration plan
  needs travels as free-form properties.
- **Other environments.** Reasoned, not tested. The content search carries
  over to any filesystem but only for PEM; Java keystores, PKCS#12, Windows
  certificate stores and HSMs each need their own reader and often a
  password or an API. The TLS scan carries over unchanged. The Kubernetes
  API collector has no equivalent outside Kubernetes. In all of them the
  result depends on being granted access by whoever runs the system, and
  the most complete view requires the most privileged access.

## Increments

All seven were completed on 2026-12-05.

0. **Complete the reference inventory.** The 20 certificates as data with
   stable identifiers, and the four new fields for all 19 entries.
1. **Node filesystem discovery.** kubeadm and OpenSSL first. This is where
   certificate identification and deduplication by fingerprint get built.
2. **Kubernetes API discovery.** Certificates, trust bundles, JWKS and which
   workloads depend on what.
3. **Network discovery.** External against in-cluster visibility, supported
   against negotiated algorithms.
4. **Artefact discovery.** Image, binaries, dependencies and source.
5. **Normalisation and CBOM.** Merge observations without losing provenance
   or location, export and validate.
6. **Coverage analysis.** Compare with the reference, investigate
   discrepancies, document blind spots.
