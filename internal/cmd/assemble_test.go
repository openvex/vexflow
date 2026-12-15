// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/openvex/vexflow/pkg/manifest"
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

	// Untriaged vulnerabilities are marked as under investigation by default
	require.True(t, opts.underInvestigation)
	require.False(t, parse("--under-investigation=false").underInvestigation)

	require.False(t, opts.includeBranch)
	require.True(t, parse("--include-branch").includeBranch)

	// What is not a digest has to be a file
	require.Error(t, parse("--product", filepath.Join(t.TempDir(), "missing")).Validate())
	require.Error(t, parse("--product", "sha256:nothex").Validate())
	require.NoError(t, parse().Validate())
}

func TestAssembleManifests(t *testing.T) {
	t.Parallel()
	const (
		// The provenance of the vexflow v0.0.6 release
		provenance = "../../pkg/manifest/testdata/vexflow-v0.0.6.intoto.jsonl"
		repository = "github.com/openvex/vexflow"
		commit     = "d224fe770158df9baf85107225cdad12dc9256b4"
		other      = "abababababababababababababababababababab"
	)
	parse := func(args ...string) *assembleOptions {
		opts := &assembleOptions{products: productOptions()}
		cmd := &cobra.Command{Use: "assemble", RunE: func(*cobra.Command, []string) error { return nil }}
		opts.AddFlags(cmd)
		cmd.SetArgs(append([]string{"--repo", "openvex/vexflow"}, args...))
		require.NoError(t, cmd.Execute())
		return opts
	}

	// A manifest tells what was built from a commit: it needs one
	require.Error(t, parse("--manifest", provenance).Validate())
	opts := parse("--manifest", provenance, "--commit", commit)
	require.NoError(t, opts.Validate())

	// The artifacts of the release, binaries and SBOMs
	artifacts, err := opts.manifestDescriptors(repository, commit)
	require.NoError(t, err)
	require.Len(t, artifacts, 6)
	require.Equal(t, "vexflow-v0.0.6-linux-amd64", artifacts[3].GetName())
	require.Len(t, artifacts[3].GetDigest()["sha256"], 64)

	// The same manifest twice still names them all, to deduplicate later
	artifacts, err = parse("--manifest", provenance, "--manifest", provenance).manifestDescriptors(repository, commit)
	require.NoError(t, err)
	require.Len(t, artifacts, 12)

	// A manifest that says nothing about the commit is an error
	_, err = opts.manifestDescriptors(repository, other)
	require.ErrorContains(t, err, "names no artifacts")
	_, err = opts.manifestDescriptors("github.com/example/project", commit)
	require.ErrorContains(t, err, "names no artifacts")

	// As is one that cannot be read
	_, err = parse("--manifest", filepath.Join(t.TempDir(), "missing.jsonl")).manifestDescriptors(repository, commit)
	require.Error(t, err)

	// The manifest signers are identity specs, and need manifests to check
	const signer = "sigstore::https://accounts.google.com::someone@example.com"
	signed := parse("--manifest", provenance, "--commit", commit, "--manifest-signer", signer, "--manifest-signer", signer)
	require.NoError(t, signed.Validate())
	ids, err := signed.manifestSignerIdentities()
	require.NoError(t, err)
	require.Len(t, ids, 2)
	require.Error(t, parse("--manifest", provenance, "--commit", commit, "--manifest-signer", "not an identity").Validate())
	require.Error(t, parse("--commit", commit, "--manifest-signer", signer).Validate())

	// A manifest that none of them signed is not read
	_, err = signed.manifestDescriptors(repository, commit)
	require.ErrorIs(t, err, manifest.ErrUntrusted)

	// No manifests, no artifacts
	artifacts, err = parse().manifestDescriptors(repository, commit)
	require.NoError(t, err)
	require.Empty(t, artifacts)
}
