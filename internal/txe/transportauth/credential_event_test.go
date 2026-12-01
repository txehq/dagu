// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package transportauth_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dagucloud/dagu/v2/internal/cmn/logger"
	"github.com/dagucloud/dagu/v2/internal/txe/authn"
	"github.com/dagucloud/dagu/v2/internal/txe/transportauth"
)

// Planted secrets: every one of them reaches the code that writes the
// credential file, and none may reach an emitted line in any form.
const (
	plantedRefresh  = "planted-refresh-SECRET-7f3a1c"
	plantedRotated  = "planted-rotated-SECRET-91c2e8"
	plantedAccess   = "planted-access-SECRET-55d0b4"
	plantedErrText  = "planted-errtext-SECRET-0be4aa"
	plantedProvider = "planted-provider-SECRET-c3d9f1"
)

var plantedSecrets = []string{plantedRefresh, plantedRotated, plantedAccess, plantedErrText, plantedProvider}

// lockedBuffer is a log sink safe for concurrent writes.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// capture returns a context whose logger writes JSON lines to the returned
// buffer, and nothing to stderr.
func capture(t *testing.T) (context.Context, *lockedBuffer) {
	t.Helper()
	sink := &lockedBuffer{}
	log := logger.NewLogger(logger.WithQuiet(), logger.WithWriter(sink), logger.WithFormat("json"))
	return logger.WithLogger(context.Background(), log), sink
}

// writeEvents returns the CredentialWriteEvent records among the lines.
func writeEvents(t *testing.T, logs string) []map[string]any {
	t.Helper()
	var events []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var record map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &record), line)
		if record["event"] == transportauth.CredentialWriteEvent {
			events = append(events, record)
		}
	}
	return events
}

// secretForms is every form of a secret that must not be printed: the text,
// its hex and base64 encodings, its URL encoding, and prefixes of its sha256
// as hex and base64 (a fingerprint is a secret's derivative too).
func secretForms(secret string) []string {
	sum := sha256.Sum256([]byte(secret))
	hexSum := hex.EncodeToString(sum[:])
	return []string{
		secret,
		hex.EncodeToString([]byte(secret)),
		base64.StdEncoding.EncodeToString([]byte(secret))[:12],
		base64.RawURLEncoding.EncodeToString([]byte(secret))[:12],
		url.QueryEscape(secret),
		hexSum[:8],
		strings.ToUpper(hexSum[:8]),
		base64.StdEncoding.EncodeToString(sum[:])[:8],
		base64.RawURLEncoding.EncodeToString(sum[:])[:8],
		// The secret's distinguishing tail alone.
		secret[len(secret)-6:],
	}
}

func assertNoSecret(t *testing.T, logs string) {
	t.Helper()
	for _, secret := range plantedSecrets {
		for _, form := range secretForms(secret) {
			assert.NotContains(t, logs, form, "a form of %s", secret[:len("planted-")+4])
		}
	}
}

// assertEvent checks an event's attribution fields.
func assertEvent(t *testing.T, event map[string]any, writer transportauth.Writer, operation, outcome string) {
	t.Helper()
	assert.Equal(t, writer.String(), event["writer"])
	assert.Equal(t, operation, event["operation"])
	assert.Equal(t, outcome, event["outcome"])
	assert.Equal(t, float64(os.Getpid()), event["pid"])
	assert.Equal(t, "machine-credential.json", event["file"])
	assert.Equal(t, string(authn.ClassWorker), event["class"])
	assert.Equal(t, machineA1, event["machine_id"])
	assert.Equal(t, clientA1Worker, event["client_id"])
	at, ok := event["at"].(string)
	require.True(t, ok, "the event carries its time")
	when, err := time.Parse(time.RFC3339Nano, at)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), when, time.Minute)
	assert.True(t, strings.HasSuffix(at, "Z"), "the time is UTC")
	for _, banned := range []string{"refresh_token", "access_token", "expires", "expiry", "error"} {
		_, present := event[banned]
		assert.False(t, present, "the event has no %s field", banned)
	}
}

func plantedCredential(endpoint string) transportauth.MachineCredential {
	return transportauth.MachineCredential{
		Schema: transportauth.CredentialSchema, Issuer: testIssuer, TokenEndpoint: endpoint,
		ClientID: clientA1Worker, Class: authn.ClassWorker, MachineID: machineA1, RefreshToken: plantedRefresh,
	}
}

func skipWithoutOwnerOnlyFiles(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("a machine credential is refused on Windows")
	}
}

func TestAWriteWithoutAWriterIsRefused(t *testing.T) {
	skipWithoutOwnerOnlyFiles(t)
	ctx, logs := capture(t)
	path := filepath.Join(t.TempDir(), "machine-credential.json")
	err := transportauth.WriteMachineCredential(ctx, transportauth.Writer{}, path, plantedCredential("https://issuer.example/token"))
	require.Error(t, err)
	_, statErr := os.Stat(path)
	assert.True(t, errors.Is(statErr, os.ErrNotExist), "nothing is written")

	require.NoError(t, transportauth.WriteMachineCredential(ctx, transportauth.WriterEnrol, path, plantedCredential("https://issuer.example/token")))
	_, err = transportauth.NewRefreshingSource(ctx, path, transportauth.Writer{})
	require.Error(t, err)
	assert.Len(t, writeEvents(t, logs.String()), 1, "only the named write is recorded")
}

// The enrolment's write is recorded once, as the enrol writer's, with no
// secret in it.
func TestAnEnrolWriteIsRecorded(t *testing.T) {
	skipWithoutOwnerOnlyFiles(t)
	ctx, logs := capture(t)
	path := filepath.Join(t.TempDir(), "machine-credential.json")
	require.NoError(t, transportauth.WriteMachineCredential(ctx, transportauth.WriterEnrol, path, plantedCredential("https://issuer.example/token")))

	events := writeEvents(t, logs.String())
	require.Len(t, events, 1)
	assertEvent(t, events[0], transportauth.WriterEnrol, "write", "replaced")
	assert.NotContains(t, events[0], "stage")
	assertNoSecret(t, logs.String())
}

// A rotation is recorded as the source's writer; a renewal that rotates
// nothing writes nothing and records nothing.
func TestARotationIsRecorded(t *testing.T) {
	skipWithoutOwnerOnlyFiles(t)
	ctx, logs := capture(t)
	c := &clock{now: time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)}
	endpoint := &tokenEndpoint{issue: func() string { return plantedAccess }}
	server := httptest.NewServer(endpoint)
	t.Cleanup(server.Close)
	path := filepath.Join(t.TempDir(), "machine-credential.json")
	require.NoError(t, transportauth.WriteMachineCredential(ctx, transportauth.WriterEnrol, path, plantedCredential(server.URL+"/token")))
	source, err := transportauth.NewRefreshingSource(ctx, path, transportauth.WriterWorker, transportauth.WithSourceClock(c.Now))
	require.NoError(t, err)

	_, err = source.Token(ctx)
	require.NoError(t, err)
	require.Len(t, writeEvents(t, logs.String()), 1, "a renewal without rotation writes nothing")

	endpoint.set(func(e *tokenEndpoint) { e.rotateTo = plantedRotated })
	c.Advance(5 * time.Minute)
	_, err = source.Token(ctx)
	require.NoError(t, err)

	events := writeEvents(t, logs.String())
	require.Len(t, events, 2)
	assertEvent(t, events[1], transportauth.WriterWorker, "rotation", "replaced")
	saved, err := transportauth.ReadMachineCredential(path)
	require.NoError(t, err)
	require.Equal(t, plantedRotated, saved.RefreshToken, "the fixture's rotation reached the file")
	assertNoSecret(t, logs.String())
}

// A rotation that cannot be saved is recorded as failed, with its stage and
// the class of its error but not the error's text; the retry that saves it
// is recorded as replaced.
func TestAFailedSaveIsRecordedWithoutItsError(t *testing.T) {
	skipWithoutOwnerOnlyFiles(t)
	if os.Geteuid() == 0 {
		t.Skip("root writes to a read-only directory")
	}
	ctx, logs := capture(t)
	c := &clock{now: time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)}
	endpoint := &tokenEndpoint{issue: func() string { return plantedAccess }}
	server := httptest.NewServer(endpoint)
	t.Cleanup(server.Close)
	dir := t.TempDir()
	path := filepath.Join(dir, "machine-credential.json")
	require.NoError(t, transportauth.WriteMachineCredential(ctx, transportauth.WriterEnrol, path, plantedCredential(server.URL+"/token")))
	source, err := transportauth.NewRefreshingSource(ctx, path, transportauth.WriterStepAuth, transportauth.WithSourceClock(c.Now))
	require.NoError(t, err)
	// A first renewal creates the lock file beside the credential.
	_, err = source.Token(ctx)
	require.NoError(t, err)

	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	endpoint.set(func(e *tokenEndpoint) { e.rotateTo = plantedRotated })
	c.Advance(5 * time.Minute)
	_, err = source.Token(ctx)
	require.NoError(t, err)
	require.Error(t, source.Unsaved())

	events := writeEvents(t, logs.String())
	require.Len(t, events, 2)
	assertEvent(t, events[1], transportauth.WriterStepAuth, "rotation", "failed")
	assert.Equal(t, "create_temp", events[1]["stage"])
	assert.Equal(t, "permission", events[1]["error_class"])

	require.NoError(t, os.Chmod(dir, 0o700))
	endpoint.set(func(e *tokenEndpoint) { e.rotateTo = "" })
	c.Advance(10 * time.Second)
	_, err = source.Token(ctx)
	require.NoError(t, err)
	require.NoError(t, source.Unsaved())

	events = writeEvents(t, logs.String())
	require.Len(t, events, 3)
	assertEvent(t, events[2], transportauth.WriterStepAuth, "save_retry", "replaced")
	assertNoSecret(t, logs.String())
}

// A rename that lands when the directory sync after it fails is recorded as
// replaced_unsynced, and the retried sync as replaced. The sync's error text
// carries a planted secret, and is never recorded.
func TestAnUnsyncedRenameIsRecordedWithoutItsError(t *testing.T) {
	skipWithoutOwnerOnlyFiles(t)
	ctx, logs := capture(t)
	c := &clock{now: time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC)}
	endpoint := &tokenEndpoint{issue: func() string { return plantedAccess }}
	server := httptest.NewServer(endpoint)
	t.Cleanup(server.Close)
	path := filepath.Join(t.TempDir(), "machine-credential.json")
	require.NoError(t, transportauth.WriteMachineCredential(ctx, transportauth.WriterEnrol, path, plantedCredential(server.URL+"/token")))
	source, err := transportauth.NewRefreshingSource(ctx, path, transportauth.WriterWorker, transportauth.WithSourceClock(c.Now))
	require.NoError(t, err)

	var failing sync.Mutex
	fail := true
	restore := transportauth.SetSyncCredentialDir(func(string) error {
		failing.Lock()
		defer failing.Unlock()
		if fail {
			return fmt.Errorf("the disk said %s and %s", plantedErrText, plantedRefresh)
		}
		return nil
	})
	t.Cleanup(restore)
	endpoint.set(func(e *tokenEndpoint) { e.rotateTo = plantedRotated })
	_, err = source.Token(ctx)
	require.NoError(t, err)
	require.Error(t, source.Unsaved())

	events := writeEvents(t, logs.String())
	require.Len(t, events, 2)
	assertEvent(t, events[1], transportauth.WriterWorker, "rotation", "replaced_unsynced")
	assert.Equal(t, "dir_sync", events[1]["stage"])
	assert.Equal(t, "other", events[1]["error_class"])

	failing.Lock()
	fail = false
	failing.Unlock()
	endpoint.set(func(e *tokenEndpoint) { e.rotateTo = "" })
	c.Advance(10 * time.Second)
	_, err = source.Token(ctx)
	require.NoError(t, err)
	require.NoError(t, source.Unsaved())

	events = writeEvents(t, logs.String())
	require.Len(t, events, 3)
	assertEvent(t, events[2], transportauth.WriterWorker, "dir_sync_retry", "replaced")
	assertNoSecret(t, logs.String())
}

// A provider that refuses, with a planted secret in its answer, causes no
// write and no event, and nothing of its answer is logged.
func TestAProviderRefusalWritesAndRecordsNothing(t *testing.T) {
	skipWithoutOwnerOnlyFiles(t)
	ctx, logs := capture(t)
	endpoint := &tokenEndpoint{
		status: http.StatusBadRequest, ctype: "application/json",
		body: `{"error":"invalid_grant","error_description":"` + plantedProvider + `"}`,
	}
	server := httptest.NewServer(endpoint)
	t.Cleanup(server.Close)
	path := filepath.Join(t.TempDir(), "machine-credential.json")
	require.NoError(t, transportauth.WriteMachineCredential(ctx, transportauth.WriterEnrol, path, plantedCredential(server.URL+"/token")))
	source, err := transportauth.NewRefreshingSource(ctx, path, transportauth.WriterWorker)
	require.NoError(t, err)

	_, err = source.Token(ctx)
	require.ErrorIs(t, err, transportauth.ErrRevoked)
	assert.Len(t, writeEvents(t, logs.String()), 1, "only the enrolment's write")
	assertNoSecret(t, logs.String())
}

// An invalid credential is refused before any file is touched, and the
// refusal is recorded with its stage.
func TestAnInvalidCredentialIsRecordedAsFailed(t *testing.T) {
	skipWithoutOwnerOnlyFiles(t)
	ctx, logs := capture(t)
	path := filepath.Join(t.TempDir(), "machine-credential.json")
	invalid := plantedCredential("https://issuer.example/token")
	invalid.RefreshToken = " " + plantedRefresh
	require.Error(t, transportauth.WriteMachineCredential(ctx, transportauth.WriterEnrol, path, invalid))

	events := writeEvents(t, logs.String())
	require.Len(t, events, 1)
	assertEvent(t, events[0], transportauth.WriterEnrol, "write", "failed")
	assert.Equal(t, "validate", events[0]["stage"])
	assert.Equal(t, "invalid", events[0]["error_class"])
	assertNoSecret(t, logs.String())
}
