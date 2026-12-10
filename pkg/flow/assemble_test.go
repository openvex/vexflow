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
	vexattestation "github.com/openvex/go-vex/pkg/attestation"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/policylabs/collector/statement/intoto"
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

func TestTriagesToAttestation(t *testing.T) {
	t.Parallel()
	branch := &api.Branch{Repository: testRepository, Name: testBranch}
	newTriage := func(id, command string, status api.TriageStatus) *api.Triage {
		return &api.Triage{
			Branch: branch,
			Status: status,
			Vulnerability: &api.Vulnerability{
				ID:        id,
				Component: &api.Package{Purl: testSubcomponent},
			},
			SlashCommands: []*api.SlashCommand{{
				Command: command,
				Date:    time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC),
				Blurb:   "Update the library",
			}},
		}
	}
	impl := &defaultImplementation{}

	att, err := impl.TriagesToAttestation([]*api.Triage{
		newTriage(testVulnerability, api.CommandAffected, api.StatusWaitingForStatement),
		newTriage("CVE-2025-0102", api.CommandFixed, api.StatusWaitingForStatement),
	})
	require.NoError(t, err)

	// The attestation is the one go-vex builds, with the official type
	require.IsType(t, &vexattestation.Attestation{}, att)
	require.Equal(t, vexattestation.PredicateType, att.GetPredicateType())

	// Two triages of a branch make one subject: the branch
	subjects := att.GetSubjects()
	require.Len(t, subjects, 1)
	require.Equal(t, branch.Identifier(), subjects[0].GetName())
	require.Equal(t, branch.ToResourceDescriptor().GetDigest(), subjects[0].GetDigest())

	// The data of the predicate is the document, as the publishers read it
	doc, err := vex.Parse(att.GetPredicate().GetData())
	require.NoError(t, err)
	require.Len(t, doc.Statements, 2)
	require.Equal(t, vex.StatusAffected, doc.Statements[0].Status)
	require.Equal(t, "Update the library", doc.Statements[0].ActionStatement)

	// What gets signed is an in-toto statement the collector reads back as
	// a VEX document
	data, err := json.Marshal(att)
	require.NoError(t, err)
	parsed, err := (&intoto.Parser{}).Parse(data)
	require.NoError(t, err)
	require.Equal(t, vexattestation.PredicateType, parsed.GetPredicateType())
	require.Len(t, parsed.GetSubjects(), 1)
	readBack, ok := parsed.GetPredicate().GetParsed().(*vex.VEX)
	require.True(t, ok)
	require.Len(t, readBack.Statements, 2)

	// A triage that is not ready to attest fails
	_, err = impl.TriagesToAttestation([]*api.Triage{
		newTriage(testVulnerability, api.CommandAffected, api.StatusWaitingForAsessment),
	})
	require.Error(t, err)
}

func TestUnderInvestigation(t *testing.T) {
	t.Parallel()
	const (
		otherPackage = "pkg:golang/example.com/other@v2.0.0"
		ghsa         = "GHSA-aaaa-bbbb-cccc"
	)
	vuln := func(id, purl string, aliases ...string) *api.Vulnerability {
		v := &api.Vulnerability{ID: id, Aliases: aliases, Summary: "A bug"}
		if purl != "" {
			v.Component = &api.Package{Purl: purl}
		}
		return v
	}
	vexed := []*vex.Statement{
		{Vulnerability: vex.Vulnerability{Name: testVulnerability}, Status: vex.StatusNotAffected},
		// A statement that names the vulnerability by an alias
		{Vulnerability: vex.Vulnerability{Name: "CVE-2025-0200", Aliases: []vex.VulnerabilityID{ghsa}}, Status: vex.StatusFixed},
		nil,
	}

	pending := underInvestigation(vexed, []*api.Vulnerability{
		// With statements: by its id, by an alias of the statement and by
		// an alias of its own
		vuln(testVulnerability, testSubcomponent),
		vuln(ghsa, testSubcomponent),
		vuln("GO-2025-0001", testSubcomponent, "CVE-2025-0200"),
		// Without: one found in two packages, twice in one of them
		vuln("CVE-2025-0300", testSubcomponent, "GHSA-xxxx-yyyy-zzzz"),
		vuln("CVE-2025-0300", otherPackage),
		vuln("CVE-2025-0300", testSubcomponent),
		// One with no package and broken entries
		vuln("CVE-2025-0400", ""),
		vuln("", testSubcomponent),
		nil,
	})
	require.Len(t, pending, 2)

	require.Equal(t, vex.VulnerabilityID("CVE-2025-0300"), pending[0].Vulnerability.Name)
	require.Equal(t, []vex.VulnerabilityID{"GHSA-xxxx-yyyy-zzzz"}, pending[0].Vulnerability.Aliases)
	require.Equal(t, vex.StatusUnderInvestigation, pending[0].Status)
	require.Nil(t, pending[0].Timestamp)
	require.Len(t, pending[0].Products, 1)
	subcomponents := make([]string, 0, len(pending[0].Products[0].Subcomponents))
	for _, sc := range pending[0].Products[0].Subcomponents {
		subcomponents = append(subcomponents, sc.ID)
	}
	require.Equal(t, []string{testSubcomponent, otherPackage}, subcomponents)

	require.Equal(t, vex.VulnerabilityID("CVE-2025-0400"), pending[1].Vulnerability.Name)
	require.Empty(t, pending[1].Products[0].Subcomponents)

	// The products are set as in any other statement, keeping the packages
	commit := strings.Repeat("ab", 20)
	branch := &api.Branch{Repository: testRepository, Name: testBranch, TargetCommit: commit}
	setStatementProducts(pending, branch, &AssembleOptions{})
	require.Len(t, pending[0].Products, 1)
	require.Equal(t, "git+https://"+testRepository+"@"+commit, pending[0].Products[0].ID)
	require.Len(t, pending[0].Products[0].Subcomponents, 2)

	// The statements make a valid document
	doc := vex.New()
	for _, s := range pending {
		doc.Statements = append(doc.Statements, *s)
	}
	for i := range doc.Statements {
		require.NoError(t, doc.Statements[i].Validate())
	}

	// Nothing found or everything with a statement: nothing to add
	require.Empty(t, underInvestigation(vexed, nil))
	require.Empty(t, underInvestigation(vexed, []*api.Vulnerability{vuln(testVulnerability, testSubcomponent)}))
	require.Len(t, underInvestigation(nil, []*api.Vulnerability{vuln(testVulnerability, testSubcomponent)}), 1)
}
