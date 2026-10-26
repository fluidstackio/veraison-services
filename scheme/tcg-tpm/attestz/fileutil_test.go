// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package attestz

import "os"

func writeFile(path, content string) error { return os.WriteFile(path, []byte(content), 0o600) }
