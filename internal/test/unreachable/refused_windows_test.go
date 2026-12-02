// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build windows

package unreachable_test

import (
	"errors"
	"syscall"
)

// wsaeConnRefused is WSAECONNREFUSED. syscall.ECONNREFUSED on Windows is a
// value of Go's own and is not what Winsock returns.
const wsaeConnRefused = syscall.Errno(10061)

func refused(err error) bool { return errors.Is(err, wsaeConnRefused) }
