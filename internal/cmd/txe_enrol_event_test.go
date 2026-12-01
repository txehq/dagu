// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dagucloud/dagu/v2/internal/cmn/logger"
	"github.com/dagucloud/dagu/v2/internal/txe/authn"
	"github.com/dagucloud/dagu/v2/internal/txe/transportauth"
)

// The enrolment's write of the credential is recorded in the command's log
// as the enrol writer's (TXE-9236), and the refresh token is not in it.
func TestTXEEnrolWriteIsRecorded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a machine credential is refused on Windows")
	}
	const planted = "planted-enrol-refresh-SECRET-4e1d"
	var logs bytes.Buffer
	ctx := logger.WithLogger(context.Background(),
		logger.NewLogger(logger.WithQuiet(), logger.WithWriter(&logs), logger.WithFormat("json")))
	path := filepath.Join(t.TempDir(), txeEnrolCredentialFile)
	require.NoError(t, txeEnrolWrite(ctx, path, transportauth.MachineCredential{
		Schema: transportauth.CredentialSchema, Issuer: "https://issuer.example/realms/test",
		TokenEndpoint: "https://issuer.example/token", ClientID: txeEnrolTestClient,
		Class: authn.ClassWorker, MachineID: txeEnrolTestMachine, RefreshToken: planted,
	}))

	var events []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
		var record map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &record), line)
		if record["event"] == transportauth.CredentialWriteEvent {
			events = append(events, record)
		}
	}
	require.Len(t, events, 1)
	assert.Equal(t, transportauth.WriterEnrol.String(), events[0]["writer"])
	assert.Equal(t, "write", events[0]["operation"])
	assert.Equal(t, "replaced", events[0]["outcome"])
	assert.Equal(t, txeEnrolCredentialFile, events[0]["file"])
	assert.Equal(t, txeEnrolTestMachine, events[0]["machine_id"])
	assert.NotContains(t, logs.String(), planted)
	assert.NotContains(t, logs.String(), planted[len(planted)-6:])
}
