// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

// Command veraison-server is the SPIRE server NodeAttestor plugin "veraison":
// it issues an agent ID only for a TPM quote the TCG-TPM collector has had
// Veraison appraise. See serverplugin.
package main

import (
	"github.com/spiffe/spire-plugin-sdk/pluginmain"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"

	"github.com/veraison/services/scheme/tcg-tpm/spire/serverplugin"
)

func main() {
	p := serverplugin.New()
	pluginmain.Serve(
		nodeattestorv1.NodeAttestorPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}
