# Socair Helm chart

Runs Socair's airlock and wizard (`socair serve --store`) as one pod: stage
open-weight models, scan them, and promote only those whose attestation a
trusted key signed.
[docs/kubernetes.md](https://github.com/defilantech/socair/blob/main/docs/kubernetes.md)
explains the design, how to reach it, and how promoted models get to LLMKube.

```
helm repo add socair https://defilantech.github.io/socair
kubectl create namespace socair
kubectl -n socair create configmap socair-trusted-keys --from-file=operator.pub
helm install intake socair/socair --version <version> -n socair \
  --set trust.trustedKeysConfigMap=socair-trusted-keys
kubectl -n socair port-forward deploy/intake-socair 8080:8080
```

The chart is also published as `oci://ghcr.io/defilantech/charts/socair`.
Both carry a build-provenance attestation;
[docs/kubernetes.md](https://github.com/defilantech/socair/blob/main/docs/kubernetes.md#install)
shows how to check it before installing.

By default the API binds the pod's loopback with no Service (it has no
authentication of its own, so `kubectl port-forward` and Kubernetes RBAC are
the gate), reads a path a request names only under the store's staging area,
egress is denied, and the pod passes the `restricted` Pod Security Standard.
To scan models from a mounted share, mount it with `extraVolumes` and
`extraVolumeMounts` and name its mount path in `scanRoots`.

## Values

| Value | Default | What it does |
|---|---|---|
| `image.repository` | `ghcr.io/defilantech/socair` | The image. |
| `image.tag` | the chart's `appVersion` | The image tag. |
| `image.digest` | `""` | Pins the image by digest; wins over `tag`. |
| `persistence.enabled` | `true` | The store on a PersistentVolumeClaim. `false` uses an emptyDir that dies with the pod. |
| `persistence.existingClaim` | `""` | Use this claim instead of creating one. |
| `persistence.size` | `200Gi` | Room for every staged model and promoted copy. |
| `persistence.storageClass` | `""` | The claim's storage class. |
| `persistence.keep` | `true` | Keep the claim on `helm uninstall`; it holds the audit log. |
| `scratch.sizeLimit` | `""` | Caps the scan-snapshot emptyDir (`SOCAIR_SCAN_TMP`). |
| `scratch.ephemeral.enabled` | `false` | A generic ephemeral claim for scratch instead, for models larger than the node's disk. |
| `scratch.ephemeral.size` | `200Gi` | Its size. |
| `scanRoots` | `[]` | Directories in the pod the API may read a model from by path (`--scan-root`), such as a mounted model share. `/store/incoming` is always one; any other path is refused. |
| `pull.enabled` | `false` | Allow pulling from Hugging Face: TCP 443 and DNS egress, no `SOCAIR_EGRESS=deny`. |
| `pull.endpoint` | `""` | A hub mirror (`SOCAIR_HF_ENDPOINT`). |
| `pull.tokenSecret.name` | `""` | A Secret holding the hub token (`HF_TOKEN`). |
| `pull.egressCIDRs` | all | Where pull egress may go. |
| `trust.trustedKeysConfigMap` | `""` | A ConfigMap of `*.pub` keys whose attestations may promote. The format LLMKube's gate reads. |
| `trust.acceptorKeysConfigMap` | `""` | A ConfigMap of `*.pub` keys whose acceptances may clear untested rows. |
| `service.enabled` | `false` | Expose the API as a Service, bound on all interfaces. |
| `service.authenticatingProxy` | `false` | Required with `service.enabled`: confirms something authenticates in front of the API. |
| `networkPolicy.enabled` | `true` | Default-deny NetworkPolicy. |
| `networkPolicy.ingressFrom` | `[]` | With a Service: the peers that may reach the API. Empty means this namespace. |
| `hub.enabled` | `false` | A read-only download endpoint for inference servers (`HF_ENDPOINT`): a second container with the store mounted read-only, and a ClusterIP Service for its port only. Needs `networkPolicy.enabled`. |
| `hub.port` | `8081` | The endpoint's container and Service port. |
| `hub.authorizedOnly` | `false` | Serve authorized models only, never one promoted with conditions. |
| `hub.ingressFrom` | pods labelled `socair.ai/hub-client=true` in namespaces labelled the same | The peers that may reach the endpoint. May not be empty. |
| `hub.service.annotations` | `{}` | Annotations on the endpoint's Service. |
| `hub.resources` | 100m CPU, 64Mi | The endpoint container's resources. |
| `oci.enabled` | `false` | A read-only OCI Distribution v1.1 + Referrers endpoint (`socair airlock serve-oci`): a sidecar container with the store mounted read-only and its own ClusterIP Service. Needs `networkPolicy.enabled`. |
| `oci.port` | `8082` | The OCI endpoint's container and Service port. |
| `oci.authorizedOnly` | `false` | Serve authorized models only, never one promoted with conditions. |
| `oci.ingressFrom` | pods labelled `socair.ai/oci-client=true` in namespaces labelled the same | The peers that may reach the OCI endpoint. May not be empty. |
| `oci.service.annotations` | `{}` | Annotations on the OCI endpoint's Service. |
| `oci.resources` | 100m CPU, 64Mi | The OCI endpoint container's resources. |
| `resources` | 500m CPU, 512Mi | Requests; set limits from a scan of your largest model. |
| `extraEnv`, `extraVolumes`, `extraVolumeMounts` | `[]` | A model share to ingest from, a signed feed, and the like. |

`values.schema.json` rejects unknown keys, so a misspelled value fails the
install instead of being ignored.

## Testing

```
helm lint --strict charts/socair
helm unittest charts/socair        # the helm-unittest plugin
scripts/chart-e2e.sh               # a kind cluster, end to end
```
