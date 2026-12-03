// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"context"
	"log/slog"

	"github.com/dagucloud/dagu/v2/internal/cmn/logger"
	"github.com/dagucloud/dagu/v2/internal/cmn/logger/tag"
)

// txeAuthzUnavailable is how an owner check answers that what it decides on
// could not be read: it logs the read that failed, once, at WARN, and
// returns errTxeAuthzUnavailable (503). The response says only that the
// owner store could not be read, so this line is the one place that names
// the step and the error beside it (TXE-9650: two Windows CI failures had a
// 503 and no line saying which read failed). check names the step, such as
// "run DAG" or "sub-run attempt"; attrs name what it read, such as the DAG
// and run id. err may be nil when the read returned nothing. No secret is
// passed here: the attrs are names and ids.
//
// Every return of errTxeAuthzUnavailable in this package goes through here;
// TestTxeAuthzUnavailableGoesThroughTheHelper refuses one that does not.
func txeAuthzUnavailable(ctx context.Context, check string, err error, attrs ...slog.Attr) error {
	tags := make([]slog.Attr, 0, len(attrs)+2)
	tags = append(tags, slog.String("check", check))
	if err != nil {
		tags = append(tags, tag.Error(err))
	}
	tags = append(tags, attrs...)
	logger.Warn(ctx, "TXE owner check could not read what it decides on", tags...)
	return errTxeAuthzUnavailable
}
