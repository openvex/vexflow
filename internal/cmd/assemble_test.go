// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestAssembleProducts(t *testing.T) {
	t.Parallel()
	const digest = "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"
	file := filepath.Join(t.TempDir(), "project-linux-amd64")
	require.NoError(t, os.WriteFile(file, []byte("binary"), 0o600))

	parse := func(args ...string) *assembleOptions {
		opts := &assembleOptions{products: productOptions()}
		cmd := &cobra.Command{Use: "assemble", RunE: func(*cobra.Command, []string) error { return nil }}
		opts.AddFlags(cmd)
		cmd.SetArgs(append([]string{"--repo", "example/project"}, args...))
		require.NoError(t, cmd.Execute())
		return opts
	}

	// The reusable subject flag is exposed as --product / -p
	opts := parse("--product", "sha256:"+digest, "-p", file, "--product", "gitCommit:"+digest[:40])
	require.NoError(t, opts.Validate())
	products, err := opts.productDescriptors()
	require.NoError(t, err)
	require.Len(t, products, 3)

	// In the order given: digests are taken as they are, files are hashed
	// and named
	require.Equal(t, map[string]string{"sha256": digest}, products[0].GetDigest())
	require.Empty(t, products[0].GetUri())
	require.Equal(t, file, products[1].GetUri())
	require.Equal(t, "project-linux-amd64", products[1].GetName())
	require.NotEmpty(t, products[1].GetDigest()["sha256"])
	require.Equal(t, map[string]string{"gitCommit": digest[:40]}, products[2].GetDigest())

	require.False(t, opts.includeBranch)
	require.True(t, parse("--include-branch").includeBranch)

	// What is not a digest has to be a file
	require.Error(t, parse("--product", filepath.Join(t.TempDir(), "missing")).Validate())
	require.Error(t, parse("--product", "sha256:nothex").Validate())
	require.NoError(t, parse().Validate())
}
