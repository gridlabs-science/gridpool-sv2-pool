# GridPool SV2 Release-Candidate Security Scope

The appliance image builds `pool_sv2` from `pool-apps/Cargo.lock`. Release CI
audits that lockfile, scans `pool-apps`, scans the complete repository history
for secrets, and scans the resulting container image. High or critical findings
in that runtime scope block release.

The repository-history secret scan uses exact Gitleaks fingerprints for 28
inherited SRI documentation, mock-fixture, and test-vector values. The baseline
does not use path or rule wildcards, so any new occurrence still fails CI.

The upstream SRI `integration-tests` workspace is not copied into the appliance
image. Its lockfile currently retains `rustls-webpki 0.101.7` through
`corepc-node -> minreq`, which Dependabot associates with a malformed-CRL denial
of service. The fixed `0.103.x` line is not semver-compatible with that upstream
test dependency. This is a development-only finding, not a dependency of
`pool_sv2`; it remains visible in Dependabot and should be removed when upstream
SRI/corepc migrates. It is not silently allowlisted as a runtime exception.

Before an appliance release, verify:

```bash
cargo audit --file pool-apps/Cargo.lock
cargo test --manifest-path pool-apps/Cargo.toml -p pool_sv2
docker buildx build --check --build-arg APP=pool_sv2 -f docker/Dockerfile .
```
