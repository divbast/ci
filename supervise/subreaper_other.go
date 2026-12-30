// SPDX-License-Identifier: BSD-2-Clause
// SPDX-FileCopyrightText: 2026 Aryan Ameri <github@aryan.ameri.coffee>

//go:build !linux

package supervise

// BecomeSubreaper does nothing where Linux's child subreaper does not
// exist: images run on Linux alone, and the tests build elsewhere too.
func BecomeSubreaper() {}
