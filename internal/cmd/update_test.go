// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openvex/vexflow/internal/config"
)

func TestApplyConfig(t *testing.T) {
	t.Parallel()
	const (
		flagRepo   = "example/flag"
		configRepo = "example/config"
		flagPrefix = "flag:"
	)
	configPrefix := "config:"

	for _, tc := range []struct {
		name         string
		data         *config.Data
		repoSet      bool
		prefixSet    bool
		expectRepo   string
		expectPrefix string
	}{
		{"no-config", nil, true, true, flagRepo, flagPrefix},
		{"empty-config", &config.Data{}, true, false, flagRepo, flagPrefix},
		{
			"repo-from-config",
			&config.Data{Repositories: []string{configRepo}},
			false, false, configRepo, flagPrefix,
		},
		{
			"first-repo-from-config",
			&config.Data{Repositories: []string{configRepo, "example/another"}},
			false, false, configRepo, flagPrefix,
		},
		{
			"command-line-repo-wins",
			&config.Data{Repositories: []string{configRepo}},
			true, false, flagRepo, flagPrefix,
		},
		{
			"prefix-from-config",
			&config.Data{RepoLabelPrefix: &configPrefix},
			true, false, flagRepo, configPrefix,
		},
		{
			"command-line-prefix-wins",
			&config.Data{RepoLabelPrefix: &configPrefix},
			true, true, flagRepo, flagPrefix,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts := &updateOptions{}
			opts.RepoLabelPrefix = flagPrefix
			if tc.repoSet {
				opts.RepoSlug = flagRepo
			}
			opts.applyConfig(tc.data, tc.repoSet, tc.prefixSet)
			require.Equal(t, tc.expectRepo, opts.RepoSlug)
			require.Equal(t, tc.expectPrefix, opts.RepoLabelPrefix)
		})
	}
}

func TestLoadConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	good := filepath.Join(dir, "vexflow.conf")
	require.NoError(t, os.WriteFile(good, []byte("repositories:\n  - example/config\n"), 0o600))
	bad := filepath.Join(dir, "bad.conf")
	require.NoError(t, os.WriteFile(bad, []byte("repositories: {"), 0o600))
	missing := filepath.Join(dir, "missing.conf")

	// No path, nothing to load
	data, err := (&updateOptions{}).loadConfig(true)
	require.NoError(t, err)
	require.Nil(t, data)

	// The default file is optional
	data, err = (&updateOptions{ConfigPath: missing}).loadConfig(false)
	require.NoError(t, err)
	require.Nil(t, data)

	// But one named in the command line has to be there
	_, err = (&updateOptions{ConfigPath: missing}).loadConfig(true)
	require.Error(t, err)

	data, err = (&updateOptions{ConfigPath: good}).loadConfig(false)
	require.NoError(t, err)
	require.Equal(t, []string{"example/config"}, data.Repositories)

	_, err = (&updateOptions{ConfigPath: bad}).loadConfig(true)
	require.Error(t, err)
}
