// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package version

import "runtime/debug"

var override string // Set by the build scripts with -ldflags -X.

func String() string {
	if override != "" {
		return override
	}
	// Plain go builds can still identify the checkout without the scripts.
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && len(setting.Value) >= 8 {
				return setting.Value[:8]
			}
		}
	}
	return "dev"
}
