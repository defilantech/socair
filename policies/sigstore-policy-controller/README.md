# Sigstore `policy-controller` Admission Policies

`ClusterImagePolicy` (`policy.sigstore.dev/v1beta1`) manifests for clusters
running [Sigstore `policy-controller`](https://github.com/sigstore/policy-controller)
that verify keyless Socair OCI bindings produced with:

```sh
socair attach registry.example/models/tiny@sha256:<manifest> \
  --attestation report.dsse.json \
  --sigstore public \
  --trusted operator.pub
```

(or `--sigstore private --fulcio-url ... --rekor-url ... --trusted-root ...`).

## Policies

| Policy | Admits promotion state |
|---|---|
| `socair-model-authorized.yaml` | `authorized` only (allowlists `artifact.match` `"file"` or `"model-directory"`) |
| `socair-model-authorized-with-conditions.yaml` | `authorized`, or `authorized_with_conditions` with wall-clock unexpired `acceptance_expires` and/or `review_expires` via Rego (`type: rego`) |

## Important Notes

- **Keyless bundles only in `policy-controller` v0.15.1:** Upstream
  `policy-controller` requires `keyless` authorities when using
  `signatureFormat: bundle` (OCI 1.1 referrers). For air-gapped clusters using
  offline Ed25519 `--key` bindings, use [`policies/kyverno`](../kyverno)
  instead.
- **Namespace opt-in:** Label namespaces you want `policy-controller` to gate
  with `policy.sigstore.dev/include=true`.
- **Container images only:** `policy-controller` inspects container, init
  container, and ephemeral container images; unlike Kyverno's custom
  extractors, it does not inspect `spec.volumes[].image` or `oci://` CLI
  arguments. See [`docs/admission.md`](../../docs/admission.md) for the full
  comparison.
