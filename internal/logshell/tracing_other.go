// SPDX-License-Identifier: Apache-2.0
// Filename: internal/logshell/tracing_other.go
//go:build !linux

package logshell

// DenyTracing does nothing here: the dumpable flag is Linux's.
func DenyTracing() error { return nil }
