// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gofrs/flock"
	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"github.com/dagucloud/dagu/v2/internal/service/worker"
	"github.com/dagucloud/dagu/v2/internal/txe/authn"
	"github.com/dagucloud/dagu/v2/internal/txe/cliauth"
	txepkg "github.com/dagucloud/dagu/v2/internal/txe/pkg"
	"github.com/dagucloud/dagu/v2/internal/txe/transportauth"
	"github.com/dagucloud/dagu/v2/internal/txe/workerchannel"
)

var (
	txeEnrolClientFlag = commandLineFlag{name: "client-id",
		usage: "This machine's own worker client at the identity provider, as the hub's administrator created it"}
	txeEnrolIssuerFlag = commandLineFlag{name: "issuer",
		usage: "Identity provider issuer URL, exactly as the provider states it (default: the hub's)"}
	txeEnrolFileFlag = commandLineFlag{name: "credential-file",
		usage: "Where the worker's credential is written (default: worker-credential.json in the TXE home)"}
	txeEnrolWaitFlag = commandLineFlag{name: "wait", defaultValue: "0",
		usage: `How long to keep the application live, re-applying each minute, until a person of the owner approves it (for example "15m"; 0 applies once)`}
	txeEnrolClassFlag = commandLineFlag{name: "class", defaultValue: "worker",
		usage: `The credential's class: "worker" for the worker and its jobs' steps, "reviewer" for the reviewer's steps`}
	txeEnrolResumeFlag = commandLineFlag{name: "resume", isBool: true,
		usage: "Apply again with the credential already written, without signing in"}
	txeEnrolHubURLFlag = commandLineFlag{name: "hub-url",
		usage: "Also ask the hub's worker channel at this address whether it admits the credential: one health check, no task"}
)

// txeChannelCheckTimeout bounds the whole channel check, the credential's
// renewal included.
const txeChannelCheckTimeout = 45 * time.Second

// txeEnrolCredentialFile is the worker credential's default name in the TXE
// home.
const txeEnrolCredentialFile = "worker-credential.json" //nolint:gosec // a file name, not a credential

// txeEnrolReviewerCredentialFile is the reviewer credential's default name in
// the TXE home: its steps read it, never the worker.
const txeEnrolReviewerCredentialFile = "reviewer-credential.json" //nolint:gosec // a file name, not a credential

// txeEnrolLockWait bounds the wait for a worker that holds the credential's
// lock: longer than one of its renewals takes.
var txeEnrolLockWait = 45 * time.Second

// txeEnrolInterval is how often a waiting enrolment applies again. The hub
// takes an application at most once a minute.
var txeEnrolInterval = time.Minute

func init() {
	txeSubcommands = append(txeSubcommands, txeEnrolCommand)
}

func txeEnrolCommand() *cobra.Command {
	cmd := NewCommand(&cobra.Command{
		Use:   "enrol",
		Short: "Enrol this machine's worker with the hub through its owner's browser sign-in",
		Long: `Give this machine's worker its own credential, then apply to the hub to enrol it.

A person of the machine's owner signs in through the system browser at the
machine's own worker client (authorization code with PKCE, as "dagu txe login"
does). The provider's offline refresh token is written to the credential file,
readable by this user only. The worker reads it from worker.auth.credential_file
and renews its access tokens from it; the hub never sees it. The provider must
issue access tokens living at most 5 minutes: a longer one is refused and the
sign-in revoked.

The command then applies to the hub with the worker's own token. The
application grants nothing: a person of the machine's owner approves it in the
hub, naming the class, client, issuer and subject this command prints. An
application is live only while its token is, so --wait keeps applying each
minute until the hub reports the machine enrolled. --resume applies again with
the credential already written, without signing in. "dagu txe enrol check"
only loads the credential file the way the worker does.

A worker that is renewing holds the credential's lock; the credential is
written only once the lock is free. Not on Windows, where the worker cannot
check that only its owner reads the file.`,
		Args: cobra.NoArgs,
	}, []commandLineFlag{txeEnrolClientFlag, txeEnrolClassFlag, txeEnrolIssuerFlag, txeEnrolFileFlag, txeEnrolWaitFlag, txeEnrolResumeFlag,
		txeLoginPromptFlag, txeLoginNoBrowser, txeJSONFlag}, runTXEEnrol)
	cmd.AddCommand(txeEnrolCheckCommand())
	return cmd
}

func txeEnrolCheckCommand() *cobra.Command {
	return NewCommand(&cobra.Command{
		Use:   "check",
		Short: "Check that the worker can load this machine's credential file",
		Long: `Load the credential file exactly as the worker does (an owner-only regular file
holding a machine credential with a usable token endpoint) and require it to be
this machine's (machine.json). It signs in nowhere and contacts nothing. The
worker installer runs it with the binary it built before it passes the file to
the worker.

With --hub-url it then does what the worker does on the worker channel, once:
it renews the credential at the provider, which may rotate the refresh token in
the file as the worker would, and asks the hub's health check over the channel.
The hub answers only an enrolled machine. It asks for no task and prints no
token. Use it before a worker is moved to the channel.`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{txeLocalAnnotation: "true"},
	}, []commandLineFlag{txeEnrolFileFlag, txeEnrolHubURLFlag, txeJSONFlag}, runTXEEnrolCheck)
}

func runTXEEnrolCheck(ctx *Context, _ []string) error {
	home, err := txepkg.DefaultHome()
	if err != nil {
		return err
	}
	machine, err := home.Machine()
	if err != nil {
		return err
	}
	path, err := txeEnrolPath(ctx, home, authn.ClassWorker)
	if err != nil {
		return err
	}
	return txeEnrolCheck(ctx, machine.MachineID, path)
}

// txeEnrolView is what enrol shows. It never holds a token.
type txeEnrolView struct {
	MachineID      string               `json:"machine_id"`
	Class          authn.Class          `json:"class"`
	OwnerID        string               `json:"owner_id"`
	ClientID       string               `json:"client_id"`
	Issuer         string               `json:"issuer"`
	Subject        string               `json:"subject,omitempty"`
	CredentialFile string               `json:"credential_file"`
	Application    *txeEnrolApplication `json:"application,omitempty"`
	// ApproveURL is the hub page where a person of the owner approves the
	// application.
	ApproveURL string `json:"approve_url,omitempty"`
	// State is "applied" (awaiting a person's approval) or "enrolled".
	State string `json:"state"`
	// StepAuth is "credential" once the machine's job steps present the
	// credential.
	StepAuth string `json:"step_auth,omitempty"`
	// resume is the command that keeps the application live.
	resume string
}

// txeEnrolApplication is the part of the hub's TxeEnrolmentApplication
// shown.
type txeEnrolApplication struct {
	Class             string    `json:"class"`
	Issuer            string    `json:"issuer"`
	Subject           string    `json:"subject"`
	ClientID          string    `json:"client_id"`
	ReceivedAt        time.Time `json:"received_at"`
	CredentialExpires time.Time `json:"credential_expires"`
}

func runTXEEnrol(ctx *Context, _ []string) error {
	if runtime.GOOS == "windows" {
		return errors.New("a machine credential cannot be kept on Windows: the worker cannot check there that only its owner reads it")
	}
	home, err := txepkg.DefaultHome()
	if err != nil {
		return err
	}
	machine, err := home.Machine()
	if err != nil {
		return err
	}
	classText, err := ctx.StringParam("class")
	if err != nil {
		return err
	}
	class := authn.Class(classText)
	if class != authn.ClassWorker && class != authn.ClassReviewer {
		return fmt.Errorf("--class %q: give worker or reviewer", classText)
	}
	path, err := txeEnrolPath(ctx, home, class)
	if err != nil {
		return err
	}
	if txeInDAGStep() {
		return errors.New("enrolment needs a person at a browser; it never runs as a DAG step")
	}
	clientID, err := ctx.StringParam("client-id")
	if err != nil {
		return err
	}
	if clientID == "" {
		return fmt.Errorf("--client-id is required: this machine's own %s client at the identity provider", class)
	}
	remote, err := txeRemoteContext(ctx)
	if err != nil {
		return err
	}
	waitText, err := ctx.StringParam("wait")
	if err != nil {
		return err
	}
	wait, err := time.ParseDuration(waitText)
	if err != nil || wait < 0 {
		return fmt.Errorf("--wait %q: give a duration such as 15m, or 0", waitText)
	}
	resume, err := ctx.Command.Flags().GetBool("resume")
	if err != nil {
		return err
	}

	view := txeEnrolView{MachineID: machine.MachineID, Class: class, OwnerID: machine.OwnerID, ClientID: clientID, CredentialFile: path,
		resume: "dagu txe enrol --client-id " + txeShellQuote(clientID)}
	if class != authn.ClassWorker {
		view.resume += " --class " + string(class)
	}
	if path != txeEnrolDefaultPath(home, class) {
		view.resume += " --credential-file " + txeShellQuote(path)
	}
	view.resume += " --resume --wait 15m"
	if !resume {
		if err := txeEnrolMachineKnown(ctx, remote, machine.MachineID); err != nil {
			return err
		}
	}
	var token string
	if resume {
		credential, err := transportauth.ReadMachineCredential(path)
		if err != nil {
			return err
		}
		if credential.Class != class {
			return fmt.Errorf("%s holds a %s credential, not this machine's %s credential: enrol again without --resume", path, credential.Class, class)
		}
		if credential.MachineID != machine.MachineID || credential.ClientID != clientID {
			return fmt.Errorf("%s is for machine %s and client %s, not machine %s and client %s: enrol again without --resume",
				path, credential.MachineID, credential.ClientID, machine.MachineID, clientID)
		}
		view.Issuer = credential.Issuer
	} else {
		issuer, err := txeEnrolIssuer(ctx, remote)
		if err != nil {
			return err
		}
		view.Issuer = issuer
		tokens, err := txeEnrolSignIn(ctx, cliauth.Provider{Issuer: issuer, ClientID: clientID, Scopes: []string{"offline_access"}},
			machine.MachineID, path, class)
		if err != nil {
			return err
		}
		view.Subject = tokens.Identity.Subject
		token = tokens.AccessToken
	}

	hub := txeEnrolHub{base: remote.baseURL, client: txeEnrolClient(remote.client), machineID: machine.MachineID, class: class}
	if token == "" || wait > 0 {
		if err := hub.await(ctx, path, wait, &view); err != nil {
			return err
		}
	} else {
		application, err := hub.apply(ctx, token)
		if err != nil {
			return err
		}
		view.Application, view.State = application, "applied"
	}
	if view.Application != nil {
		view.ApproveURL = txeEnrolApproveURL(remote.baseURL, machine.MachineID, clientID, class)
	}
	// Once the hub takes the credential as this machine, the machine's job
	// steps present it from now on (txeStepRemote). Recorded only then: an
	// application alone changes nothing a step does.
	if view.State == "enrolled" {
		hub, err := cliauth.NormalizeHub(remote.baseURL)
		if err != nil {
			return err
		}
		if err := home.SetStepCredential(string(class), path, hub); err != nil {
			return fmt.Errorf("the machine is enrolled, but its job steps could not be told to use the credential: %w", err)
		}
		view.StepAuth = txepkg.StepModeCredential
	}
	return txeOutput(ctx, view, func(p *txePrinter) { printEnrol(p, view) })
}

// txeEnrolApproveURL is the hub page that lists the machine's applications,
// with this one preselected: the hub's address without its API root.
func txeEnrolApproveURL(apiBase, machineID, clientID string, class authn.Class) string {
	base := strings.TrimSuffix(strings.TrimRight(apiBase, "/"), "/api/v1")
	q := url.Values{"class": {string(class)}, "client_id": {clientID}}
	return base + "/txe/machines/" + url.PathEscape(machineID) + "?" + q.Encode()
}

// txeEnrolMachineKnown asks the hub, before anyone signs in for the
// machine, whether it knows this machine for the CLI's owner. Only a
// signed-in CLI asks: the hub answers its sign-in by owner, and 404 is
// another owner's machine or none. Without a sign-in nothing is asked.
func txeEnrolMachineKnown(ctx *Context, remote *remoteClient, machineID string) error {
	authed, err := txeHubAuth(ctx, remote)
	if err != nil {
		return err
	}
	if authed == remote {
		return nil
	}
	var out struct {
		MachineID string `json:"machine_id"`
	}
	err = authed.do(ctx, http.MethodGet, "/txe/machines/"+url.PathEscape(machineID), nil, &out, nil)
	var rerr *remoteError
	if errors.As(err, &rerr) && rerr.NotFound() {
		return fmt.Errorf("the hub has no machine %s of this sign-in's owner: record it with \"dagu txe machine create\", or sign in as a person of its owner", machineID)
	}
	if err != nil {
		return fmt.Errorf("ask the hub about machine %s: %w", machineID, err)
	}
	return nil
}

// txeEnrolChecked is what --check shows. It never holds a token.
type txeEnrolChecked struct {
	CredentialFile string `json:"credential_file"`
	MachineID      string `json:"machine_id"`
	ClientID       string `json:"client_id"`
	Issuer         string `json:"issuer"`
	// Hub and Channel are the worker channel asked with --hub-url, and the
	// health it answered.
	Hub     string `json:"hub,omitempty"`
	Channel string `json:"channel,omitempty"`
}

// txeEnrolCheck loads the credential exactly as the worker does
// (transportauth.ReadMachineCredential: owner-only regular file, known
// fields, a usable token endpoint) and requires it to be this machine's.
func txeEnrolCheck(ctx *Context, machineID, path string) error {
	credential, err := transportauth.ReadMachineCredential(path)
	if err != nil {
		return err
	}
	// The worker loads only a worker's credential (TXE-4733).
	if credential.Class != authn.ClassWorker {
		return fmt.Errorf("%s holds a %s credential; the worker loads only this machine's worker credential", path, credential.Class)
	}
	if credential.MachineID != machineID {
		return fmt.Errorf("%s is for machine %s, but this machine is %s", path, credential.MachineID, machineID)
	}
	view := txeEnrolChecked{CredentialFile: path, MachineID: credential.MachineID, ClientID: credential.ClientID, Issuer: credential.Issuer}
	hubURL, err := ctx.StringParam("hub-url")
	if err != nil {
		return err
	}
	if hubURL != "" {
		health, err := txeChannelCheck(ctx, hubURL, path)
		if err != nil {
			return err
		}
		view.Hub, view.Channel = hubURL, health
	}
	return txeOutput(ctx, view, func(p *txePrinter) {
		p.f("credential %s: the worker can load it (machine %s, client %s at %s)\n", path, view.MachineID, view.ClientID, view.Issuer)
		if view.Channel != "" {
			p.f("worker channel %s: the hub admits machine %s and answers %s; no task was asked for\n", view.Hub, view.MachineID, view.Channel)
		}
	})
}

// txeChannelCheck renews the credential at path as the worker does and asks
// the hub's health over the worker channel: the one call a hub answers an
// enrolled machine that hands it nothing to run.
func txeChannelCheck(ctx context.Context, hubURL, path string) (string, error) {
	base, err := worker.ChannelBaseURL(hubURL)
	if err != nil {
		return "", fmt.Errorf("--hub-url: %w", err)
	}
	source, err := transportauth.NewRefreshingSource(ctx, path, transportauth.WriterEnrolChannelCheck)
	if err != nil {
		return "", err
	}
	conn, err := workerchannel.NewConn(workerchannel.ClientConfig{BaseURL: base, Credentials: transportauth.NewWorkerCredentials(source)})
	if err != nil {
		return "", fmt.Errorf("--hub-url: %w", err)
	}
	defer func() { _ = conn.Close() }()
	callCtx, cancel := context.WithTimeout(ctx, txeChannelCheckTimeout)
	defer cancel()
	// The credential is renewed first, so that what the machine and its
	// provider refuse is never taken for the hub's refusal. The call below
	// presents the token renewed here.
	if _, err := source.Token(callCtx); err != nil {
		return "", txeCredentialError(err)
	}
	// A renewal may have rotated the refresh token. Unless the file holds the
	// new one, the worker would present a retired one.
	if unsaved := source.Unsaved(); unsaved != nil {
		return "", fmt.Errorf("this machine's renewed credential could not be saved, so the file still holds a refresh token the provider may have retired; fix the cause and run the check again before the worker starts: %w", unsaved)
	}
	resp, err := grpc_health_v1.NewHealthClient(conn).Check(callCtx, &grpc_health_v1.HealthCheckRequest{})
	if err != nil {
		return "", txeChannelCheckError(hubURL, err)
	}
	return resp.GetStatus().String(), nil
}

// txeCredentialError says why the machine's credential could not be renewed.
// Nothing was asked of the hub.
func txeCredentialError(err error) error {
	switch {
	case errors.Is(err, transportauth.ErrRevoked):
		return fmt.Errorf("the identity provider refused this machine's credential, so nothing was asked of the hub: %w", err)
	case errors.Is(err, transportauth.ErrProviderUnavailable):
		return fmt.Errorf("the identity provider could not renew this machine's credential, so nothing was asked of the hub: %w", err)
	}
	return fmt.Errorf("this machine's credential could not be renewed, so nothing was asked of the hub: %w", err)
}

// txeChannelCheckError says how the hub's channel answered, in words a person
// can act on.
func txeChannelCheckError(hubURL string, err error) error {
	code := status.Code(err)
	if code == codes.Unauthenticated || code == codes.PermissionDenied {
		return fmt.Errorf("the hub at %s refused this machine on its worker channel: it is not enrolled there, or not for this credential's client and issuer: %w", hubURL, err)
	}
	if code == codes.Unavailable || code == codes.DeadlineExceeded {
		return fmt.Errorf("the worker channel at %s did not answer: check the address, and that the hub serves the channel: %w", hubURL, err)
	}
	return fmt.Errorf("the worker channel at %s: %w", hubURL, err)
}

// txeEnrolPath is the credential file: the flag, made absolute, or the TXE
// home's default.
func txeEnrolPath(ctx *Context, home txepkg.Home, class authn.Class) (string, error) {
	path, err := ctx.StringParam("credential-file")
	if err != nil {
		return "", err
	}
	if path != "" {
		return filepath.Abs(path)
	}
	return txeEnrolDefaultPath(home, class), nil
}

// txeEnrolDefaultPath is the class's credential file in the TXE home.
func txeEnrolDefaultPath(home txepkg.Home, class authn.Class) string {
	if class == authn.ClassReviewer {
		return filepath.Join(home.Root, txeEnrolReviewerCredentialFile)
	}
	return filepath.Join(home.Root, txeEnrolCredentialFile)
}

// txeEnrolIssuer is --issuer, or the issuer the hub names for its CLI.
func txeEnrolIssuer(ctx *Context, remote *remoteClient) (string, error) {
	issuer, err := ctx.StringParam("issuer")
	if err != nil {
		return "", err
	}
	if issuer != "" {
		return issuer, nil
	}
	cfg, err := cliauth.DiscoverHub(ctx, remote.baseURL, remote.client)
	if errors.Is(err, cliauth.ErrHubNoSignIn) {
		return "", errors.New("the hub does not name its identity provider: give --issuer")
	}
	if err != nil {
		return "", err
	}
	return cfg.Issuer, nil
}

// txeEnrolSignIn signs the owner's person in at the worker client and writes
// the worker credential. A sign-in that cannot become the credential is
// revoked at the provider.
func txeEnrolSignIn(ctx *Context, p cliauth.Provider, machineID, path string, class authn.Class) (*cliauth.Tokens, error) {
	prompt, err := ctx.StringParam("prompt")
	if err != nil {
		return nil, err
	}
	noBrowser, err := ctx.Command.Flags().GetBool("no-browser")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	opts := cliauth.AuthorizeOptions{Out: ctx.Command.ErrOrStderr(), Prompt: prompt}
	if !noBrowser {
		opts.OpenBrowser = txeOpenBrowser
	}
	tokens, err := cliauth.Authorize(ctx, p, opts)
	if err != nil {
		return nil, err
	}
	written := false
	defer func() {
		if !written {
			_, _ = revokeQuietly(ctx, &cliauth.Entry{Provider: p, RefreshToken: tokens.RefreshToken})
		}
	}()
	// The worker refuses a token living longer than the hub accepts; this
	// says so now rather than at the worker's first renewal.
	if left := time.Until(tokens.Expiry); left > authn.MaxTokenLifetime {
		return nil, fmt.Errorf("the identity provider issued an access token living %s; the worker client must be limited to %s",
			left.Round(time.Second), authn.MaxTokenLifetime)
	}
	endpoints, err := cliauth.Discover(ctx, p, nil)
	if err != nil {
		return nil, err
	}
	credential := transportauth.MachineCredential{
		Schema: transportauth.CredentialSchema, Issuer: p.Issuer, TokenEndpoint: endpoints.Token,
		ClientID: p.ClientID, Class: class, MachineID: machineID, RefreshToken: tokens.RefreshToken,
	}
	if err := txeEnrolWrite(ctx, path, credential); err != nil {
		return nil, err
	}
	written = true
	return tokens, nil
}

// txeEnrolWrite writes the credential while holding the lock a worker holds
// over its renewals, so a renewal in flight cannot save its rotated token
// over this one.
func txeEnrolWrite(ctx context.Context, path string, credential transportauth.MachineCredential) error {
	lock := flock.New(path + ".lock")
	lockCtx, cancel := context.WithTimeout(ctx, txeEnrolLockWait)
	defer cancel()
	locked, err := lock.TryLockContext(lockCtx, 50*time.Millisecond)
	if err != nil || !locked {
		if ctx.Err() == nil && (err == nil || errors.Is(err, context.DeadlineExceeded)) {
			return fmt.Errorf("a worker holds %s.lock: stop this machine's worker and enrol again", path)
		}
		return fmt.Errorf("lock %s: %w", path, err)
	}
	defer func() { _ = lock.Unlock() }()
	return transportauth.WriteMachineCredential(ctx, transportauth.WriterEnrol, path, credential)
}

// txeEnrolClient is client without redirects: the worker's token goes to
// the hub's own address only.
func txeEnrolClient(client *http.Client) *http.Client {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// txeEnrolHub calls the hub with the worker's own token.
type txeEnrolHub struct {
	base      string
	client    *http.Client
	machineID string
	// class is the class being enrolled. The hub decides an application's
	// class from the token's client; one it decides otherwise is refused.
	class authn.Class
}

func (h txeEnrolHub) apply(ctx context.Context, token string) (*txeEnrolApplication, error) {
	var out txeEnrolApplication
	path := "/txe/machines/" + url.PathEscape(h.machineID) + "/enrolment-applications"
	if err := h.call(ctx, http.MethodPost, path, token, &out); err != nil {
		return nil, fmt.Errorf("apply to enrol: %w", err)
	}
	if authn.Class(out.Class) != h.class {
		return nil, fmt.Errorf("the hub takes client %s as a %q client, not %q: enrol it with --class %s, or use this machine's %s client",
			out.ClientID, out.Class, h.class, out.Class, h.class)
	}
	return &out, nil
}

// enrolled reports whether the hub takes the worker's token as this
// machine, enrolled.
func (h txeEnrolHub) enrolled(ctx context.Context, token string) (bool, error) {
	var out struct {
		State     string `json:"state"`
		Principal struct {
			Class string `json:"class"`
		} `json:"principal"`
		Scope struct {
			MachineID string `json:"machine_id"`
		} `json:"scope"`
	}
	if err := h.call(ctx, http.MethodGet, cliauth.HubIdentityPath, token, &out); err != nil {
		return false, fmt.Errorf("ask the hub whether the machine is enrolled: %w", err)
	}
	if out.State != "bound" || out.Scope.MachineID != h.machineID {
		return false, nil
	}
	// Bound, but as another class: recording it under this one would make
	// its steps present a token the hub refuses on their routes.
	if authn.Class(out.Principal.Class) != h.class {
		return false, fmt.Errorf("the hub takes this credential as this machine's %q credential, not %q: enrol with --class %s, or use this machine's %s client",
			out.Principal.Class, h.class, out.Principal.Class, h.class)
	}
	return true, nil
}

func (h txeEnrolHub) call(ctx context.Context, method, path, token string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(h.base, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return txeEnrolError(resp.StatusCode, body)
	}
	return json.Unmarshal(body, out)
}

// txeEnrolError explains the hub's refusal.
func txeEnrolError(status int, body []byte) error {
	var e struct {
		Message string `json:"message"`
		Details struct {
			Code string `json:"code"`
		} `json:"details"`
	}
	_ = json.Unmarshal(body, &e)
	why := ""
	switch {
	case status == http.StatusUnauthorized:
		why = "the hub refused the worker's token: is this client in the hub's txe.authn.clients as a worker?"
	case status == http.StatusServiceUnavailable:
		why = "the hub could not reach the identity provider; try again shortly"
	case status == http.StatusNotFound:
		why = "the hub knows no such machine of this identity's owner: sign in as a person of the machine's owner"
	case e.Details.Code == "unbound":
		why = "this identity is bound to no owner: a person of the machine's owner must sign in"
	case e.Details.Code == "credential_stale":
		why = "the application's token expired before it was approved: apply again"
	}
	msg := fmt.Sprintf("HTTP %d", status)
	if e.Details.Code != "" {
		msg += " " + e.Details.Code
	}
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if why != "" {
		msg += " (" + why + ")"
	}
	return errors.New(msg)
}

// await applies with tokens renewed from the credential file, until the hub
// reports the machine enrolled or wait runs out; with no wait it applies
// once. Renewal goes through the worker's own source, so a rotated refresh
// token is saved as the worker would save it.
func (h txeEnrolHub) await(ctx context.Context, path string, wait time.Duration, view *txeEnrolView) error {
	source, err := transportauth.NewRefreshingSource(ctx, path, transportauth.WriterEnrolWait, transportauth.WithHTTPClient(&http.Client{Timeout: defaultRemoteTimeout}))
	if err != nil {
		return err
	}
	deadline := time.Now().Add(wait)
	for {
		err := h.round(ctx, source, path, view)
		if errors.Is(err, errTxeEnrolled) {
			return nil
		}
		var renewal *txeEnrolRenewalError
		if err != nil && !errors.As(err, &renewal) {
			return err
		}
		// A renewal the provider did not answer is retried while time is
		// left; the last round's failure is the outcome.
		if !time.Now().Add(txeEnrolInterval).Before(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(txeEnrolInterval):
		}
	}
}

// errTxeEnrolled ends a waiting enrolment: the hub reports it enrolled.
var errTxeEnrolled = errors.New("enrolled")

// txeEnrolRenewalError is a renewal the provider gave no verdict on; it may
// be tried again.
type txeEnrolRenewalError struct{ err error }

func (e *txeEnrolRenewalError) Error() string { return e.err.Error() }
func (e *txeEnrolRenewalError) Unwrap() error { return e.err }

// round renews the worker's token, then asks the hub whether the machine is
// enrolled and, if not, applies.
func (h txeEnrolHub) round(ctx context.Context, source *transportauth.RefreshingSource, path string, view *txeEnrolView) error {
	token, err := source.Token(ctx)
	if errors.Is(err, transportauth.ErrRevoked) {
		return fmt.Errorf("%w; run dagu txe enrol again without --resume", err)
	}
	if err != nil {
		return &txeEnrolRenewalError{err: err}
	}
	// The provider may have retired the refresh token on file; one that
	// lives only in this process is lost when it exits.
	if unsaved := source.Unsaved(); unsaved != nil {
		return fmt.Errorf("%w; %s no longer holds a usable credential: make its directory writable and run dagu txe enrol again without --resume",
			unsaved, path)
	}
	done, err := h.enrolled(ctx, token)
	if err != nil {
		return err
	}
	if done {
		view.State, view.Application = "enrolled", nil
		return errTxeEnrolled
	}
	application, err := h.apply(ctx, token)
	if err != nil {
		return err
	}
	view.Application, view.State, view.Subject = application, "applied", application.Subject
	return nil
}

// txeShellQuote quotes s for a POSIX shell when it needs it.
func txeShellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-_./:@", r)
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func printEnrol(p *txePrinter, v txeEnrolView) {
	p.f("machine:  %s (owner %s)\n", v.MachineID, v.OwnerID)
	p.f("client:   %s at %s\n", v.ClientID, v.Issuer)
	p.f("credential: %s\n", v.CredentialFile)
	switch {
	case v.State == "enrolled":
		p.f("Enrolled: the hub takes this machine's %s credential.\n", v.Class)
		if v.StepAuth != "" {
			p.f("This machine's %s steps now present it, and never the context's API key.\n", v.Class)
		}
	case v.Application != nil:
		a := v.Application
		p.f("Applied; the application is live until %s.\n", a.CredentialExpires.Format(time.RFC3339))
		p.f("A person of owner %s approves it in the hub: class %s, client %s, issuer %s, subject %s.\n",
			v.OwnerID, a.Class, a.ClientID, a.Issuer, a.Subject)
		p.f("Approve at %s\n", v.ApproveURL)
		p.f("Until then, keep it live with: %s\n", v.resume)
	}
	// Only the worker class configures the worker; the worker refuses a
	// reviewer's credential (TXE-4733), whose steps find it through the
	// machine's step-auth record instead.
	if v.Class == authn.ClassReviewer {
		if v.StepAuth != "" {
			p.f("This machine's reviewer steps read it through client/step-auth.json; do not give it to the worker.\n")
		} else {
			p.f("Once the hub enrols it, this machine's reviewer steps read it through client/step-auth.json; do not give it to the worker.\n")
		}
		return
	}
	p.f("The worker reads it from worker.auth.credential_file: %s (or DAGU_WORKER_AUTH_CREDENTIAL_FILE).\n", v.CredentialFile)
}
