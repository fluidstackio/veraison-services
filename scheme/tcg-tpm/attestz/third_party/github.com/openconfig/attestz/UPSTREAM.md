# Vendored from openconfig/attestz

- Source: https://github.com/openconfig/attestz
- Commit: `543156e9ceb2b93dfe1307d08dcb368078c69a58` (2026-10-21)
- Files: `proto/common_definitions.proto`, `proto/tpm_enrollz.proto`,
  `proto/tpm_attestz.proto`, `LICENSE` (Apache-2.0)
- Local changes: none. The `.proto` files are byte-for-byte upstream. Go
  package placement is overridden at generation time (see `../../../gen.sh`),
  not by editing `go_package`.

To bump: replace the three `.proto` files with the new upstream revision,
update the commit above, run `./gen.sh`, and run `go test ./...` from
`scheme/tcg-tpm/attestz`. Review the diff of `pb/` — a renamed or renumbered
field is a wire-compatibility change against every switch already enrolled.
