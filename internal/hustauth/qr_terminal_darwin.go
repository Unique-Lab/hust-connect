// SPDX-FileCopyrightText: 2026 hc authors
// SPDX-License-Identifier: AGPL-3.0-only

package hustauth

import "golang.org/x/sys/unix"

const getTerminalSettings = unix.TIOCGETA
const setTerminalSettings = unix.TIOCSETA
