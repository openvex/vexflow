// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"testing"

	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

const (
	testOrg      = "example"
	testRepo     = ".vexflow"
	testTriage   = "https://github.com/example/.vexflow"
	testWorkflow = "https://github.com/" + DefaultSignerWorkflow
	testEmail    = "someone@example.com"
	testGoogle   = "https://accounts.google.com"

	// sigPerson names the test signature of a person
	sigPerson = "person"
)

// signedBy returns the verification of a valid signature of a GitHub Actions
// workflow (san) run for a repository (source).
func signedBy(issuer, san, source string) *sapi.Verification {
	return &sapi.Verification{
		Signature: &sapi.SignatureVerification{
			Verified: true,
			Identities: []*sapi.Identity{{Sigstore: &sapi.IdentitySigstore{
				Issuer: issuer, Identity: san, SourceRepositoryUri: source,
			}}},
		},
	}
}

// TestTriageSigners checks which signatures the triage signers match. The
// discovery agent drops the attestations whose signature matches none.
func TestTriageSigners(t *testing.T) {
	t.Parallel()

	signatures := []struct {
		name         string
		verification *sapi.Verification
	}{
		{"tag", signedBy(actionsIssuer, testWorkflow+"@refs/tags/v1.0.0", testTriage)},
		{"commit", signedBy(actionsIssuer, testWorkflow+"@1decce633fdb558e821da92c869f44fe0398a6df", testTriage)},
		// The reusable workflow called from another repository
		{"other-caller", signedBy(actionsIssuer, testWorkflow+"@refs/tags/v1.0.0", "https://github.com/mallory/.vexflow")},
		// A workflow of the triage repository itself
		{"own-workflow", signedBy(actionsIssuer, testTriage+"/.github/workflows/other.yaml@refs/heads/main", testTriage)},
		// Lookalikes of the reusable workflow
		{"other-org", signedBy(actionsIssuer, "https://github.com/mallory/actions/.github/workflows/triage.yaml@refs/heads/main", testTriage)},
		{"prefixed", signedBy(actionsIssuer, "https://evil.example/"+testWorkflow+"@refs/tags/v1.0.0", testTriage)},
		{"no-ref", signedBy(actionsIssuer, testWorkflow+"@", testTriage)},
		{"other-issuer", signedBy(testGoogle, testWorkflow+"@refs/tags/v1.0.0", testTriage)},
		{sigPerson, signedBy(testGoogle, testEmail, "")},
	}
	matched := func(p *Publisher) []string {
		ret := []string{}
		for _, sig := range signatures {
			for _, id := range p.signers() {
				if sig.verification.MatchesIdentity(id) {
					ret = append(ret, sig.name)
					break
				}
			}
		}
		return ret
	}

	// By default only the reusable workflow called from the triage repository
	p, err := New(WithOrg(testOrg), WithRepo(testRepo))
	require.NoError(t, err)
	require.Equal(t, []string{"tag", "commit"}, matched(p))

	// Configured signers replace the default
	p, err = New(WithOrg(testOrg), WithRepo(testRepo), WithTriageSigners("sigstore::"+testGoogle+"::"+testEmail))
	require.NoError(t, err)
	require.Equal(t, []string{sigPerson}, matched(p))

	// Any of them is enough
	p, err = New(
		WithOrg(testOrg), WithRepo(testRepo),
		WithTriageSigners(
			"sigstore::"+testGoogle+"::"+testEmail,
			`sigstore(regexp)::https://token\.actions\.githubusercontent\.com::https://github\.com/example/\.vexflow/.*`,
		),
	)
	require.NoError(t, err)
	require.Equal(t, []string{"own-workflow", sigPerson}, matched(p))

	_, err = New(WithTriageSigners("not an identity"))
	require.Error(t, err)
}

func TestReadBranchVEX(t *testing.T) {
	t.Parallel()
	// Without a repository there is no store to read
	p, err := New()
	require.NoError(t, err)
	_, err = p.ReadBranchVEX(&api.Branch{Repository: "github.com/example/project", Name: "main"})
	require.Error(t, err)
}
