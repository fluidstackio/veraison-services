// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package certutil

import (
	"fmt"
	"net/url"
)

func parseURI(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return nil, fmt.Errorf("certutil: SAN URI %q is not an absolute URI", s)
	}
	return u, nil
}
