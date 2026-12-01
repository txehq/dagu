// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package transportauth

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/dagucloud/dagu/v2/internal/cmn/logger"
)

// CredentialWriteEvent is the event every write of a machine credential file
// records (TXE-9236), so that a rewrite of the file can be attributed to the
// process and code path that made it.
//
// Every field is fixed vocabulary or identity a log already carries. The
// event never holds a token, anything derived from one, the credential's
// expiry, a provider's answer or an error's text.
const CredentialWriteEvent = "txe.machine_credential.write" //nolint:gosec // an event name, not a credential

// Writer names the code path that writes a machine credential file. It is a
// closed set: the only values are the Writer constants of this package, and
// the zero Writer is refused.
type Writer struct{ name string }

// String returns the writer's name as the event records it.
func (w Writer) String() string { return w.name }

// The writers of a machine credential file. A new code path that writes the
// file, or builds a RefreshingSource that may rewrite it, adds its own here;
// TestCredentialPersistenceCallSitesAreRegistered fails until it is listed.
var (
	// WriterEnrol is "dagu txe enrol" writing the credential it obtained.
	WriterEnrol = Writer{"enrol"}
	// WriterEnrolWait is "dagu txe enrol" renewing while it waits for the
	// hub's approval.
	WriterEnrolWait = Writer{"enrol-wait"}
	// WriterEnrolChannelCheck is "dagu txe enrol check --hub-url".
	WriterEnrolChannelCheck = Writer{"enrol-channel-check"}
	// WriterWorker is the worker presenting the credential to its hub.
	WriterWorker = Writer{"worker"}
	// WriterStepAuth is a job step presenting the machine's credential to
	// the hub.
	WriterStepAuth = Writer{"step-auth"}
)

var errNoWriter = errors.New("transportauth: a machine credential writer must name itself with a transportauth.Writer")

func (w Writer) check() error {
	if w.name == "" {
		return errNoWriter
	}
	return nil
}

// credentialOperation is why a credential file is written.
type credentialOperation string

const (
	// opWrite is WriteMachineCredential: a whole credential is written.
	opWrite credentialOperation = "write"
	// opRotation saves the refresh token a renewal rotated to.
	opRotation credentialOperation = "rotation"
	// opSaveRetry saves again a rotated refresh token an earlier save lost.
	opSaveRetry credentialOperation = "save_retry"
	// opDirSyncRetry syncs the directory of a rename that landed when the
	// sync after it failed.
	opDirSyncRetry credentialOperation = "dir_sync_retry"
)

// writeStage is the step of a write that failed.
type writeStage string

const (
	stageNone        writeStage = ""
	stageUnsupported writeStage = "unsupported_os"
	stageValidate    writeStage = "validate"
	stageEncode      writeStage = "encode"
	stageCreateTemp  writeStage = "create_temp"
	stageChmod       writeStage = "chmod"
	stageWrite       writeStage = "write"
	stageSync        writeStage = "sync"
	stageClose       writeStage = "close"
	stageRename      writeStage = "rename"
	stageDirSync     writeStage = "dir_sync"
)

// The outcomes an event records.
const (
	// outcomeReplaced: the file durably holds the credential.
	outcomeReplaced = "replaced"
	// outcomeReplacedUnsynced: the file holds the credential, but the
	// directory sync after the rename failed, so a crash may lose it.
	outcomeReplacedUnsynced = "replaced_unsynced"
	// outcomeFailed: the file does not hold the credential.
	outcomeFailed = "failed"
)

// persistCredential is the only caller of writeMachineCredential: it writes
// the credential and records the write's event, whatever its outcome.
func persistCredential(log logger.Logger, writer Writer, op credentialOperation, path string, credential MachineCredential) (renamed bool, err error) {
	renamed, stage, err := writeMachineCredential(path, credential)
	emitCredentialWrite(log, writer, op, path, credential, renamed, stage, err)
	return renamed, err
}

// resyncCredentialDir retries the directory sync of a rename that landed,
// and records the retry's event. The file already holds the credential, so a
// failed retry is recorded as replaced_unsynced.
func resyncCredentialDir(log logger.Logger, writer Writer, path string, credential MachineCredential) error {
	err := syncCredentialDir(filepath.Dir(path))
	stage := stageNone
	if err != nil {
		stage = stageDirSync
	}
	emitCredentialWrite(log, writer, opDirSyncRetry, path, credential, true, stage, err)
	return err
}

// emitCredentialWrite records one write of a credential file. It reads only
// the credential's identity, never its refresh token, and only the class of
// err, never its text.
func emitCredentialWrite(log logger.Logger, writer Writer, op credentialOperation, path string, credential MachineCredential, renamed bool, stage writeStage, err error) {
	outcome := outcomeReplaced
	switch {
	case err != nil && renamed:
		outcome = outcomeReplacedUnsynced
	case err != nil:
		outcome = outcomeFailed
	}
	attrs := []slog.Attr{
		slog.String("event", CredentialWriteEvent),
		slog.String("writer", writer.String()),
		slog.String("operation", string(op)),
		slog.String("outcome", outcome),
		slog.String("at", time.Now().UTC().Format(time.RFC3339Nano)),
		slog.Int("pid", os.Getpid()),
		slog.String("file", filepath.Base(path)),
		slog.String("class", string(credential.Class)),
		slog.String("machine_id", credential.MachineID),
		slog.String("client_id", credential.ClientID),
	}
	if err == nil {
		log.Info("Machine credential written", attrs...)
		return
	}
	attrs = append(attrs, slog.String("stage", string(stage)), slog.String("error_class", errorClass(stage, err)))
	log.Warn("Machine credential write failed", attrs...)
}

// errorClass names the kind of a write's failure from a closed set. An
// error's text can carry anything its producer put there, so it is never
// recorded.
func errorClass(stage writeStage, err error) string {
	switch {
	case stage == stageUnsupported:
		return "unsupported"
	case stage == stageValidate:
		return "invalid"
	case errors.Is(err, fs.ErrPermission):
		return "permission"
	case errors.Is(err, fs.ErrNotExist):
		return "not_exist"
	case errors.Is(err, fs.ErrExist):
		return "exists"
	case errors.Is(err, syscall.ENOSPC):
		return "no_space"
	case errors.Is(err, syscall.EROFS):
		return "read_only"
	default:
		return "other"
	}
}
