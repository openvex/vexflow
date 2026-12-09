// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/stretchr/testify/require"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

const (
	testRepository    = "github.com/example/project"
	testBranch        = "main"
	testFile          = "version.txt"
	testSubcomponent  = "pkg:golang/example.com/lib@v1.1.0"
	testVulnerability = "CVE-2025-0101"
	testDigest        = "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"
)

// newTestRepo returns a git repository with a branch of two commits and a
// third commit that is in another branch, and the hashes of the three.
func newTestRepo(t *testing.T) (repo *git.Repository, dir, first, second, other string) {
	t.Helper()
	dir = t.TempDir()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	worktree, err := repo.Worktree()
	require.NoError(t, err)

	commit := func(content string) string {
		require.NoError(t, os.WriteFile(filepath.Join(dir, testFile), []byte(content), 0o600))
		_, err := worktree.Add(testFile)
		require.NoError(t, err)
		hash, err := worktree.Commit(content, &git.CommitOptions{
			Author: &object.Signature{Name: "Test", Email: "test@example.com", When: time.Unix(1700000000, 0)},
		})
		require.NoError(t, err)
		return hash.String()
	}

	first = commit("one")
	second = commit("two")

	// A commit in a branch of its own, then back to the tip of the branch
	head, err := repo.Head()
	require.NoError(t, err)
	require.NoError(t, worktree.Checkout(&git.CheckoutOptions{
		Branch: plumbing.NewBranchReferenceName("other"), Create: true,
	}))
	other = commit("three")
	require.NoError(t, worktree.Checkout(&git.CheckoutOptions{Branch: head.Name(), Force: true}))

	return repo, dir, first, second, other
}

func TestCheckoutBranchCommit(t *testing.T) {
	t.Parallel()
	_, _, first, second, other := newTestRepo(t)

	for _, tc := range []struct {
		name     string
		target   string
		mustFail bool
		content  string
	}{
		{"last-commit", "", false, "two"},
		{"last-commit-named", second, false, "two"},
		{"earlier-commit", first, false, "one"},
		{"other-branch", other, true, ""},
		{"unknown-commit", strings.Repeat("a", 40), true, ""},
		{"short-hash", first[:8], true, ""},
		{"branch-name", "other", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Each case works on a repository of its own: checking out moves
			// the working tree. The hashes are the same in all of them.
			repo, dir, _, _, _ := newTestRepo(t)
			branch := &api.Branch{Repository: testRepository, Name: testBranch, TargetCommit: tc.target}

			err := checkoutBranchCommit(repo, branch)
			if tc.mustFail {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, second, branch.LastCommit)
			require.Equal(t, tc.target, branch.TargetCommit)

			content, err := os.ReadFile(filepath.Join(dir, testFile)) //nolint:gosec // a file of the test
			require.NoError(t, err)
			require.Equal(t, tc.content, string(content))
		})
	}
}

func TestSetStatementProducts(t *testing.T) {
	t.Parallel()
	commit := strings.Repeat("ab", 20)
	commitID := "git+https://github.com/example/project@" + commit
	newBranch := func(target string) *api.Branch {
		// The last commit seen is never what the statements are about
		return &api.Branch{
			Repository: testRepository, Name: testBranch,
			LastCommit: strings.Repeat("cd", 20), TargetCommit: target,
		}
	}
	branchID := newBranch("").ToVexComponent().ID

	newStatements := func() []*vex.Statement {
		return []*vex.Statement{
			{
				Vulnerability: vex.Vulnerability{Name: testVulnerability},
				Products: []vex.Product{{
					Component:     *newBranch("").ToVexComponent(),
					Subcomponents: []vex.Subcomponent{{Component: vex.Component{ID: testSubcomponent}}},
				}},
			},
			// A statement with no products
			{Vulnerability: vex.Vulnerability{Name: "CVE-2025-0002"}},
		}
	}
	artifact := &gointoto.ResourceDescriptor{
		Uri:    "file:project-linux-amd64",
		Digest: map[string]string{gointoto.AlgorithmSHA256.String(): testDigest},
	}
	ids := func(s *vex.Statement) []string {
		ret := make([]string, 0, len(s.Products))
		for i := range s.Products {
			ret = append(ret, s.Products[i].ID)
		}
		return ret
	}

	opts := func(includeBranch bool, subjects ...*gointoto.ResourceDescriptor) *AssembleOptions {
		return &AssembleOptions{Subjects: subjects, IncludeBranch: includeBranch}
	}

	for _, tc := range []struct {
		name   string
		target string
		opts   *AssembleOptions
		expect []string
	}{
		// The statements are about the branch only when there is nothing else
		{"branch", "", opts(false), []string{branchID}},
		{"branch-no-options", "", nil, []string{branchID}},
		{"branch-asked-for", "", opts(true), []string{branchID}},
		// A commit or artifacts take its place
		{"commit", commit, opts(false), []string{commitID}},
		{"artifact", "", opts(false, artifact), []string{artifact.GetUri()}},
		{"commit-and-artifact", commit, opts(false, artifact), []string{commitID, artifact.GetUri()}},
		// ... unless it is asked for
		{"commit-with-branch", commit, opts(true), []string{branchID, commitID}},
		{"artifact-with-branch", "", opts(true, artifact), []string{branchID, artifact.GetUri()}},
		{"all", commit, opts(true, artifact), []string{branchID, commitID, artifact.GetUri()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			statements := newStatements()
			setStatementProducts(statements, newBranch(tc.target), tc.opts)

			// All statements get the same products, each with the
			// subcomponents the statement had
			for i, s := range statements {
				require.Equal(t, tc.expect, ids(s))
				for j := range s.Products {
					require.Len(t, s.Products[j].Subcomponents, 1-i)
				}
			}
		})
	}

	// The products carry the hashes and identifiers to match them
	statements := newStatements()
	setStatementProducts(statements, newBranch(commit), opts(false, artifact))
	products := statements[0].Products
	require.Equal(t, vex.Hash(commit), products[0].Hashes[vex.SHA1])
	require.Equal(t, "pkg:github/example/project@"+commit, products[0].Identifiers[vex.PURL])
	require.Equal(t, vex.Hash(testDigest), products[1].Hashes[vex.SHA256])
}

func TestAttestBranchDocument(t *testing.T) {
	t.Parallel()
	commit := strings.Repeat("ab", 20)
	newBranch := func(target string) *api.Branch {
		return &api.Branch{
			Repository: testRepository, Name: testBranch,
			LastCommit: strings.Repeat("cd", 20), TargetCommit: target,
		}
	}
	branchName := newBranch("").Identifier()
	commitName := testRepository + "@" + commit
	artifact := &gointoto.ResourceDescriptor{
		Name:   "project-linux-amd64",
		Digest: map[string]string{gointoto.AlgorithmSHA256.String(): testDigest},
	}
	other := &gointoto.ResourceDescriptor{
		Name:   "project-darwin-arm64",
		Digest: map[string]string{gointoto.AlgorithmSHA256.String(): strings.Repeat("0", 64)},
	}

	// A document with a statement that only names the first artifact, and
	// one with no statements at all.
	withStatement := func() *vex.VEX {
		doc := vex.New()
		doc.Statements = []vex.Statement{{
			Vulnerability: vex.Vulnerability{Name: testVulnerability},
			Products: []vex.Product{{Component: vex.Component{
				ID:     "file:project-linux-amd64",
				Hashes: map[vex.Algorithm]vex.Hash{vex.SHA256: testDigest},
			}}},
		}}
		return &doc
	}
	empty := func() *vex.VEX {
		doc := vex.New()
		return &doc
	}

	for _, tc := range []struct {
		name   string
		doc    func() *vex.VEX
		target string
		opts   *AssembleOptions
		expect []string
	}{
		{"branch", withStatement, "", nil, []string{branchName}},
		{"commit", withStatement, commit, &AssembleOptions{}, []string{commitName}},
		{
			"commit-and-artifacts", withStatement, commit,
			&AssembleOptions{Subjects: []*gointoto.ResourceDescriptor{artifact, other}},
			[]string{commitName, artifact.GetName(), other.GetName()},
		},
		{
			// All subjects are there even when no statement names them
			"no-statements", empty, commit,
			&AssembleOptions{Subjects: []*gointoto.ResourceDescriptor{artifact, other}},
			[]string{commitName, artifact.GetName(), other.GetName()},
		},
		{
			"artifacts-only", empty, "",
			&AssembleOptions{Subjects: []*gointoto.ResourceDescriptor{artifact}},
			[]string{artifact.GetName()},
		},
		{
			"with-branch", empty, commit,
			&AssembleOptions{Subjects: []*gointoto.ResourceDescriptor{artifact}, IncludeBranch: true},
			[]string{branchName, commitName, artifact.GetName()},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			att, err := (&Manager{}).AttestBranchDocument(tc.doc(), newBranch(tc.target), tc.opts)
			require.NoError(t, err)

			names := make([]string, 0, len(att.GetSubject()))
			for _, s := range att.GetSubject() {
				names = append(names, s.GetName())
				require.NotEmpty(t, s.GetDigest())
			}
			require.Equal(t, tc.expect, names)

			// It serializes as an in-toto statement with the document
			data, err := json.Marshal(att)
			require.NoError(t, err)
			parsed := struct {
				Type          string `json:"_type"`
				PredicateType string `json:"predicateType"`
				Subject       []struct {
					Name   string            `json:"name"`
					Digest map[string]string `json:"digest"`
				} `json:"subject"`
				Predicate struct {
					Context string `json:"@context"`
				} `json:"predicate"`
			}{}
			require.NoError(t, json.Unmarshal(data, &parsed))
			require.Equal(t, "https://in-toto.io/Statement/v1", parsed.Type)
			require.Equal(t, "https://openvex.dev/ns/v0.2.0", parsed.PredicateType)
			require.Len(t, parsed.Subject, len(tc.expect))
			require.NotEmpty(t, parsed.Predicate.Context)
			if tc.target != "" {
				i := slices.Index(tc.expect, commitName)
				require.Equal(t, map[string]string{"gitCommit": commit}, parsed.Subject[i].Digest)
			}
		})
	}

	// A subject without a digest cannot be attested
	_, err := (&Manager{}).AttestBranchDocument(empty(), newBranch(commit), &AssembleOptions{
		Subjects: []*gointoto.ResourceDescriptor{{Name: "nothing"}},
	})
	require.Error(t, err)
	_, err = (&Manager{}).AttestBranchDocument(nil, newBranch(commit), nil)
	require.Error(t, err)
}
