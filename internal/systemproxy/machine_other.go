//go:build !darwin

// SPDX-FileCopyrightText: 2026 hc authors
//
// SPDX-License-Identifier: AGPL-3.0-only

package systemproxy

func machineClaimPending() bool       { return false }
func claimMachine(*Transaction) error { return nil }
