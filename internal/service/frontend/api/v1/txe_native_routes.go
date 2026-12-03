// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package api

import (
	"context"
	"errors"
	"log/slog"

	"github.com/dagucloud/dagu/v2/internal/cmn/logger/tag"
	"github.com/dagucloud/dagu/v2/internal/dagrun"
	"github.com/dagucloud/dagu/v2/internal/intake"
	"github.com/dagucloud/dagu/v2/internal/ir"
	"github.com/dagucloud/dagu/v2/internal/persis"
	"github.com/dagucloud/dagu/v2/internal/txe/authz"
	"github.com/dagucloud/dagu/v2/internal/txe/txeauth"
)

// Owner decisions on the native routes S4 and S4b left to the hub's roles
// and workspaces (TXE-4741): a DAG's webhooks, notifications, incidents,
// settings and browser cache, deleting a run, and answering or restarting
// a run's agent session.
//
// Each route keeps its own role check first, so a caller held to its owner,
// which has no role, is refused there as before and gains nothing. The
// owner decision is then made as txeNativeCheck makes it for every native
// route: in off nothing more; in observe a would-deny is logged; in enforce
// a legacy credential sees no DAG, and the platform administrator only
// views an owner's.

// txeDAGRoute decides permission on the DAG a route names, after the
// route's own role check.
func (a *API) txeDAGRoute(ctx context.Context, fileName string, permission authz.Permission) error {
	if a.txeAuth == nil {
		return nil
	}
	return a.txeNativeCheck(ctx, txeCanonicalDAGName(fileName), permission, func() error { return nil })
}

// txeDAGFileRoute is txeDAGRoute for a route keyed by a DAG file: it
// decides the file's name, and, when the file loads and declares the name
// of an owner's DAG, that DAG as well (txeOwnedIdentity), so an ordinary
// file declaring an owner's DAG name is decided as that owner's. A file that
// does not exist is decided by its name alone; one that cannot be read is
// not taken for no owner's where owners are decided.
func (a *API) txeDAGFileRoute(ctx context.Context, fileName string, permission authz.Permission) error {
	if a.txeAuth == nil {
		return nil
	}
	if err := a.txeDAGRoute(ctx, fileName, permission); err != nil {
		return err
	}
	dag, err := a.dagRepository.GetMetadata(ctx, fileName)
	switch {
	case errors.Is(err, persis.ErrDAGNotFound):
		return nil
	case err != nil || dag == nil:
		if a.txeOwnerOnly(ctx) || a.txeAuth.Mode() == authz.ModeEnforce {
			return txeAuthzUnavailable(ctx, "DAG metadata", err, tag.DAG(fileName))
		}
		return nil
	}
	if identity := txeOwnedIdentity(dag); identity != txeCanonicalDAGName(fileName) {
		return a.txeDAGRoute(ctx, identity, permission)
	}
	return nil
}

// txeWebhookTrigger decides a webhook trigger of dag. A webhook token is no
// owner's principal, so where owners are enforced it starts no owner's DAG:
// it is answered as a webhook that does not exist, and in observe it is
// logged as one enforce would refuse. A job's DAG is admitted as any start
// of it is, in every mode: a retired or paused job is not run by its
// webhook either.
//
// The owner rule itself is txeauth.DecideUnboundTrigger, shared with the
// Dagu Cloud public-webhook relay; the decision it returns is what lets the
// run be queued (intake.QueueRequest.Unbound).
func (a *API) txeWebhookTrigger(ctx context.Context, dag *ir.DAG) (intake.UnboundTrigger, error) {
	if a.txeAuth == nil {
		decision, err := txeauth.DecideUnboundTrigger(authz.ModeOff, true, dag, func(string) (bool, error) { return false, nil })
		return decision.Trigger, err
	}
	mode := a.txeAuth.Mode()
	var res authz.Resource
	decision, err := txeauth.DecideUnboundTrigger(mode, true, dag, func(identity string) (bool, error) {
		found, owned, err := a.txeNativeResource(ctx, identity)
		res = found
		return owned, err
	})
	switch {
	case errors.Is(err, txeauth.ErrUnboundOwnerUnknown):
		return intake.UnboundTrigger{}, txeAuthzUnavailable(ctx, "webhook DAG owner", err, tag.DAG(dag.Name))
	case errors.Is(err, txeauth.ErrUnboundOwnerDAG):
		return intake.UnboundTrigger{}, errTxeNativeNotFound
	case err != nil:
		return intake.UnboundTrigger{}, err
	}
	if decision.WouldDeny {
		a.txeLogDecision(ctx, txeCall{mode: mode}, authz.PermissionExecute, res, authz.Decision{
			Allowed: true, Mode: mode, Evaluated: true, WouldDeny: true, Reason: authz.ReasonUnbound})
	}
	if err := a.txeAdmitDAG(ctx, dag); err != nil {
		return intake.UnboundTrigger{}, err
	}
	return decision.Trigger, nil
}

// txeWebhookVisible reports whether the caller may see the webhook of the
// DAG dagName in a list: whether it may view that DAG.
func (a *API) txeWebhookVisible(ctx context.Context, dagName string) bool {
	if a.txeAuth == nil {
		return true
	}
	return a.txeNativeVisible(ctx, txeCanonicalDAGName(dagName))
}

// txeOwnedIdentity is the name of the owner's DAG that dag is, for a
// decision on it: the first of its file's name, the name of the file it
// was loaded from (all a queued run's DAG keeps of its file, as enqueueing
// clears its location) and the name it declares that is an owner's DAG
// name, or else its file's name. A file that declares another name than
// its own answers here to whichever an owner holds, so an alias of an
// owner's DAG is decided as that DAG and never as one of no owner. A run
// is stored under the name its DAG declares, so a run's DAG is read from
// its attempt.
//
// The definition is txeauth.OwnedDAGIdentity, which the scheduler shares.
func txeOwnedIdentity(dag *ir.DAG) string {
	return txeauth.OwnedDAGIdentity(dag)
}

// txeRunRoute decides permission on a run's DAG after the route's own
// check: on runName, the name the run is stored under, and on the DAG its
// attempt ran as its owner holds it (txeOwnedIdentity), when the attempt
// can be read. Both must allow.
func (a *API) txeRunRoute(ctx context.Context, runName string, attempt dagrun.Attempt, permission authz.Permission) error {
	if a.txeAuth == nil {
		return nil
	}
	if err := a.txeDAGRoute(ctx, runName, permission); err != nil {
		return err
	}
	if attempt == nil {
		return nil
	}
	dag, err := attempt.ReadDAG(ctx)
	if err != nil || dag == nil {
		// The run exists, but which DAG it ran cannot be read: it cannot be
		// shown to be no owner's, so where owners are decided it is not
		// taken for one.
		if a.txeOwnerOnly(ctx) || a.txeAuth.Mode() == authz.ModeEnforce {
			return txeAuthzUnavailable(ctx, "run DAG", err, tag.DAG(runName), slog.String("attempt", attempt.ID()))
		}
		return nil
	}
	if identity := txeOwnedIdentity(dag); identity != txeCanonicalDAGName(runName) {
		return a.txeDAGRoute(ctx, identity, permission)
	}
	return nil
}

// txeRunPathMaxDepth bounds the walk from a sub-run up to its root.
const txeRunPathMaxDepth = 64

// txeSubRunPathRoute is txeRunRoute on every run above a sub-run: its root
// run and each run between them, read from their attempts, so a sub-run is
// governed by the owner of every DAG on its path. A run on the path that
// cannot be read is not taken for no owner's where owners are decided.
func (a *API) txeSubRunPathRoute(ctx context.Context, root ir.DAGRunRef, status *ir.DAGRunStatus, permission authz.Permission) error {
	if a.txeAuth == nil {
		return nil
	}
	strict := a.txeOwnerOnly(ctx) || a.txeAuth.Mode() == authz.ModeEnforce
	unreadable := func(check string, err error, run ir.DAGRunRef) error {
		if strict {
			return txeAuthzUnavailable(ctx, check, err, tag.DAG(run.Name), tag.RunID(run.ID),
				slog.String("root", root.String()))
		}
		return nil
	}
	rootAttempt, err := a.dagRunRepository.FindAttempt(ctx, root)
	if err != nil {
		if strict {
			return unreadable("root run attempt", err, root)
		}
		rootAttempt = nil
	}
	if err := a.txeRunRoute(ctx, root.Name, rootAttempt, permission); err != nil {
		return err
	}
	parent := status.Parent
	for depth := 0; !parent.Zero() && parent.ID != root.ID; depth++ {
		if depth == txeRunPathMaxDepth {
			return unreadable("sub-run path deeper than its bound", nil, parent)
		}
		attempt, err := a.dagRunRepository.FindSubAttempt(ctx, root, parent.ID)
		if err != nil {
			return unreadable("sub-run path attempt", err, parent)
		}
		if err := a.txeRunRoute(ctx, parent.Name, attempt, permission); err != nil {
			return err
		}
		next, err := attempt.ReadStatus(ctx)
		if err != nil || next == nil {
			return unreadable("sub-run path status", err, parent)
		}
		parent = next.Parent
	}
	return nil
}
