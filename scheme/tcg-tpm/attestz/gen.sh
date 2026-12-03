#!/usr/bin/env bash
# Regenerate the attestz gRPC stubs from the vendored OpenConfig protos.
#
#   ./gen.sh            Go stubs into ./pb (committed)
#   ./gen.sh python     also Python stubs into ./pygen (not committed; needs grpcio-tools)
#
# The upstream protos import each other as
# "github.com/openconfig/attestz/proto/<file>.proto", so --proto_path points at
# third_party/, where that path exists verbatim. go_package upstream is
# "github.com/openconfig/attestz"; it is remapped per file with M= so the Go
# package lands in this module, and `module=` strips our module prefix so the
# output is ./pb/*.pb.go rather than a nested tree.
set -euo pipefail
cd "$(dirname "$0")"

PROTO_ROOT=third_party
UPSTREAM=github.com/openconfig/attestz/proto
GOPKG=github.com/veraison/services/scheme/tcg-tpm/attestz/pb
MODULE=github.com/veraison/services/scheme/tcg-tpm/attestz
FILES=(common_definitions.proto tpm_enrollz.proto tpm_attestz.proto)

export PATH="$(go env GOPATH)/bin:$PATH"
command -v protoc >/dev/null || { echo "protoc not found: run \`make gen\` (it runs this script in the deploy/Dockerfile.gen container)"; exit 1; }

# Pin the plugin versions to what go.mod resolves (tools.go), not whatever is on PATH.
PGG=$(mktemp -d)
trap 'rm -rf "$PGG"' EXIT
( cd ../../.. && go build -o "$PGG/protoc-gen-go" google.golang.org/protobuf/cmd/protoc-gen-go \
             && go build -o "$PGG/protoc-gen-go-grpc" google.golang.org/grpc/cmd/protoc-gen-go-grpc )

MOPTS=()
for f in "${FILES[@]}"; do
  MOPTS+=("--go_opt=M${UPSTREAM}/${f}=${GOPKG};pb" "--go-grpc_opt=M${UPSTREAM}/${f}=${GOPKG};pb")
done
SRCS=()
for f in "${FILES[@]}"; do SRCS+=("${UPSTREAM}/${f}"); done

rm -f pb/*.pb.go
protoc --plugin="$PGG/protoc-gen-go" --plugin="$PGG/protoc-gen-go-grpc" \
  --proto_path="$PROTO_ROOT" \
  --go_out=. --go_opt=module="$MODULE" "${MOPTS[@]}" \
  --go-grpc_out=. --go-grpc_opt=module="$MODULE" \
  "${SRCS[@]}"
echo "Go stubs: $(ls pb/*.pb.go | tr '\n' ' ')"

if [ "${1:-}" = "python" ]; then
  if python3 -c 'import grpc_tools' 2>/dev/null; then
    rm -rf pygen && mkdir -p pygen
    python3 -m grpc_tools.protoc --proto_path="$PROTO_ROOT" \
      --python_out=pygen --grpc_python_out=pygen --pyi_out=pygen "${SRCS[@]}"
    echo "Python stubs: pygen/github/com/openconfig/attestz/proto/"
  else
    echo "python3 -m grpc_tools not available; pip install grpcio-tools"; exit 1
  fi
fi
