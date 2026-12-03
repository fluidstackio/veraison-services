// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Package ingest turns vendor-published reference-value material into CoRIMs a
// Veraison deployment will accept, through one pipeline with several entry
// points:
//
//   - a firmware package (NVIDIA's model: CoRIMs travel inside the firmware
//     bundle), extracted in a sandbox and searched for CoRIMs;
//   - CoRIM files handed over directly;
//   - the NVIDIA RIM service, by RIM id.
//
// Whatever the entry point, every CoRIM goes through the same gates, in
// order: its signature is verified against the vendor's PKI (or it is refused,
// unless the policy allows unsigned material), it is rewritten in the
// canonical form Veraison parses with the profile the consuming scheme
// expects, it is signed under the deployment's own CoRIM CA (or left unsigned
// for a lab), and it is either submitted to the provisioning service or staged
// to disk for an offline signing step. A JSON report records every decision.
//
// The package itself is never executed and nothing it contains is run: a
// self-extracting package is read by libarchive, archives are unpacked by Go,
// and in the docker sandbox even that happens in a container with no network,
// no capabilities, a read-only root and hard resource limits.
package ingest
