---
type: operations
title: Releases, images, and nightly sweeps
description: How a version is released, what the container images hold, and how the cluster simulator runs every night and delivers what it finds.
tags: [release, container-image, nightly, ci, object-storage]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-23T21:27:38.085Z
sources:
  - id: openwiki-source-6f5d0d2ce650448ea4bb2ac4
    resource: repo://.github/workflows/image.yml
  - id: openwiki-source-4d1d392666be6dfdd7a91a2e
    resource: repo://.github/workflows/release.yml
  - id: openwiki-source-b9178d09ae68be7802d283e6
    resource: repo://aether/nightly.py
  - id: openwiki-source-bb1ebe868e35e9e500714501
    resource: repo://Dockerfile
generated: { by: "claude-code", at: "2026-12-23T21:27:38.085Z" }
---

# Releases, images, and nightly sweeps

## Making a release

1. Write the notes in `CHANGELOG.md` under `## X.Y.Z`.
2. Change `VERSION` to `X.Y.Z`.
3. Merge to `main`.

`.github/workflows/release.yml` does the rest. It builds, runs the self-test, tests the unpacked
tarball, tags the commit `vX.Y.Z`, and publishes. It stops if the changelog has no such section. If the
release exists already, a push to `main` does nothing.

A release has the tarball, the ISO, and `SHA256SUMS`. The tarball holds the kernel, seed images (one
with Lua and SQLite), the programs with symbols, and the tools. `make dist` builds it here, and
`make dist-test` boots it from another directory. `make dist` downloads the Lua and SQLite sources.

## Images

The `Dockerfile` has two results:

| Target | |
|---|---|
| `runner` | the built tree in `/opt/laplace` with QEMU; runs `make selftest` by default, as user 1000 |
| `disk` | the bootable ISO as a disk image for virtual-machine platforms |

`.github/workflows/image.yml` builds and tests both on pull requests. A push to `main` also publishes
and signs them. The runner is tested as it is used: read-only, without capabilities, and with KVM.

## The nightly sweep

```sh
tools/laplace-sim nightly deploy/nightly.json --out found/
```

The manifest lists jobs. Each has a scenario, and either `schedules` (random fault plans) or
`explore_s` (seconds of [search from deep states](../workflows/cluster-simulation.md#searching-deeper)).
Seeds come from the date, so each night tries new ones. The log prints them, and `first_seed` fixes
them.

What breaks a rule is shrunk, recorded, and verified. One case per rule is kept. The command fails if
anything was found or not delivered.

### Delivery

Files always stay in the output directory. Environment variables turn on more:

| Variables | Effect |
|---|---|
| `LAPLACE_S3_ENDPOINT`, `_BUCKET`, `_REGION`, `_KEY_ID`, `_SECRET` | the transcript and the bundle go to an S3 bucket, named by their SHA-256 |
| `LAPLACE_INBOX_URL`, `LAPLACE_INBOX_SECRET` | a summary is posted to a webhook, with the transcript's digest as its idempotency key |

Failed requests are tried up to four times. Redirects are not followed, so the secret goes only where
you said.

`deploy/oikos/nightly-sweep.yaml` is an example of a Kubernetes job. It needs a node with `/dev/kvm` and no
privileges.

A [bundle](../workflows/bundles.md) holds the program's memory. Choose the bucket accordingly.

## Tests

`tests/release/smoke.sh` tests the tarball. `tests/qemu/transcript_gate.py` covers what a sweep
produces.
