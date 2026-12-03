// Copyright (C) 2026 Yota Hamada
// SPDX-License-Identifier: GPL-3.0-or-later

package devtoolsgate

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestWithoutCodeSignClone pins how Chrome's code-sign clone is turned off
// on macOS: within the last --disable-features, the one Chrome reads.
func TestWithoutCodeSignClone(t *testing.T) {
	t.Parallel()
	const off = "--disable-features=" + codeSignCloneFeature
	tests := []struct {
		name string
		goos string
		args []string
		want []string
	}{
		{
			name: "joins the features the SDK turns off",
			goos: "darwin",
			args: []string{"--disable-features=Translate,RenderDocument", "--no-first-run"},
			want: []string{"--disable-features=Translate,RenderDocument," + codeSignCloneFeature, "--no-first-run"},
		},
		{
			name: "joins the last of two, which Chrome reads",
			goos: "darwin",
			args: []string{"--disable-features=Translate", "--mute-audio", "--disable-features=PrivacySandboxSettings4"},
			want: []string{"--disable-features=Translate", "--mute-audio", "--disable-features=PrivacySandboxSettings4," + codeSignCloneFeature},
		},
		{
			name: "comes first when nothing is turned off",
			goos: "darwin",
			args: []string{"--remote-debugging-pipe", "about:blank"},
			want: []string{off, "--remote-debugging-pipe", "about:blank"},
		},
		{
			name: "fills an empty list",
			goos: "darwin",
			args: []string{"--disable-features=", "about:blank"},
			want: []string{off, "about:blank"},
		},
		{
			name: "fills a flag without a value",
			goos: "darwin",
			args: []string{"--disable-features", "about:blank"},
			want: []string{off, "about:blank"},
		},
		{
			name: "is not repeated",
			goos: "darwin",
			args: []string{"--disable-features=Translate," + codeSignCloneFeature},
			want: []string{"--disable-features=Translate," + codeSignCloneFeature},
		},
		{
			name: "ignores what follows --, which Chrome does not read as switches",
			goos: "darwin",
			args: []string{"--mute-audio", "--", "--disable-features=Translate"},
			want: []string{off, "--mute-audio", "--", "--disable-features=Translate"},
		},
		{
			name: "leaves linux as it is",
			goos: "linux",
			args: []string{"--disable-features=Translate", "about:blank"},
			want: []string{"--disable-features=Translate", "about:blank"},
		},
		{
			name: "leaves windows as it is",
			goos: "windows",
			args: []string{"about:blank"},
			want: []string{"about:blank"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			before := slices.Clone(tt.args)
			got := withoutCodeSignClone(tt.goos, tt.args)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, before, tt.args, "the caller's arguments are not changed")
			assert.Equal(t, got, withoutCodeSignClone(tt.goos, got), "turning it off twice changes nothing")
		})
	}
}

// TestWithoutCodeSignCloneKeepsTheSDKFeatures: the gate's own arguments
// keep every feature the SDK turns off, and gain the clone on macOS.
func TestWithoutCodeSignCloneKeepsTheSDKFeatures(t *testing.T) {
	t.Parallel()
	args := withoutCodeSignClone("darwin", ChromeArgs(LaunchOptions{UserDataDir: "/tmp/p"}))
	var disabled []string
	for _, arg := range args {
		if features, ok := strings.CutPrefix(arg, "--disable-features="); ok {
			disabled = append(disabled, features)
		}
	}
	require.Len(t, disabled, 1, "one --disable-features, so none is lost")
	assert.Equal(t, strings.TrimPrefix(sdkDefaultChromeFlags[0], "--disable-features=")+","+codeSignCloneFeature, disabled[0])
}

// TestLaunchBrowserTurnsOffTheCodeSignCloneOnMacOS launches the fake browser
// the way each platform launches Chrome and reads the arguments it was
// given: a browser started for macOS makes no code-sign clone (TXE-9714),
// and one started for another platform is given its arguments as they are.
func TestLaunchBrowserTurnsOffTheCodeSignCloneOnMacOS(t *testing.T) {
	t.Parallel()
	self, err := os.Executable()
	require.NoError(t, err)
	tests := []struct {
		goos     string
		cloneOff bool
	}{
		{goos: "darwin", cloneOff: true},
		{goos: "linux"},
		{goos: "windows"},
	}
	for _, tt := range tests {
		t.Run(tt.goos, func(t *testing.T) {
			t.Parallel()
			browser, err := launchBrowserOn(tt.goos, Config{
				Token:      NewToken(),
				Executable: self,
				Args:       fakeBrowserArgs(),
			})
			require.NoError(t, err)
			t.Cleanup(func() { _ = browser.end() })

			argv := fakeBrowserArgv(t, browser.pipe)
			assert.Equal(t, tt.cloneOff, slices.Contains(argv, "--disable-features="+codeSignCloneFeature), "argv: %q", argv)
			assert.Contains(t, argv, fakeBrowserMarker, "the caller's arguments are all passed")
		})
	}
}

// fakeBrowserArgv asks the fake browser at the other end of p for the
// arguments it was started with. The test's -timeout ends a browser that
// never answers.
func fakeBrowserArgv(t *testing.T, p *pipe) []string {
	t.Helper()
	require.NoError(t, p.write([]byte(`{"id":1,"method":"Fake.argv"}`)))
	for {
		data, err := p.read()
		require.NoError(t, err, "the fake browser answers before it exits")
		var reply struct {
			ID     int `json:"id"`
			Result struct {
				Argv []string `json:"argv"`
			} `json:"result"`
		}
		require.NoError(t, json.Unmarshal(data, &reply))
		if reply.ID == 1 {
			return reply.Result.Argv
		}
	}
}
