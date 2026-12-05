| Certificate | tls-scan-host | tls-scan-pod | kubernetes-api-read | kubernetes-api-read-secrets | node-filesystem | tls-scan-node-loopback | image-filesystem |
|---|---|---|---|---|---|---|---|
| C-01 frontend serving | yes | yes | - | yes | yes | yes | - |
| C-02 backend serving | - | yes | - | yes | yes | - | - |
| C-03 lab root CA | - | - | yes | yes | yes | - | - |
| C-04 cluster CA | - | - | yes | yes | yes | - | - |
| C-05 API server serving | yes | yes | - | - | yes | yes | - |
| C-06 etcd CA | - | - | - | - | yes | - | - |
| C-07 etcd server | - | yes | - | - | yes | yes | - |
| C-08 etcd peer | - | yes | - | - | yes | - | - |
| C-09 etcd healthcheck client | - | - | - | - | yes | - | - |
| C-10 API server etcd client | - | - | - | - | yes | - | - |
| C-11 front-proxy CA | - | - | yes | yes | yes | - | - |
| C-12 front-proxy client | - | - | - | - | yes | - | - |
| C-13 API server kubelet client | - | - | - | - | yes | - | - |
| C-14 kubelet serving | - | yes | - | - | yes | yes | - |
| C-15 kubelet serving CA | - | yes | - | - | yes | yes | - |
| C-16 administrator client | - | - | - | - | yes | - | - |
| C-17 super-admin client | - | - | - | - | yes | - | - |
| C-18 controller manager client | - | - | - | - | yes | - | - |
| C-19 scheduler client | - | - | - | - | yes | - | - |
| C-20 kubelet client | - | - | - | - | yes | - | - |
| **Reference certificates** | 2 of 20 | 7 of 20 | 3 of 20 | 5 of 20 | 20 of 20 | 5 of 20 | 0 of 20 |
| **Not in the reference** | 0 | 0 | 0 | 0 | 163 | 4 | 0 |
merged: 187 unique certificates (20 in the reference, 167 not), 1 public keys, 18 TLS endpoints
