// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"errors"
	"testing"

	"github.com/policylabs/attestation"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"
)

const (
	testOrg      = "example"
	testRepo     = ".vexflow"
	testTriage   = "https://github.com/example/.vexflow"
	testWorkflow = "https://github.com/" + DefaultSignerWorkflow
	testEmail    = "someone@example.com"
	testGoogle   = "https://accounts.google.com"
)

// fakeEnvelope is an attestation that verifies to a canned result
type fakeEnvelope struct {
	attestation.Envelope
	name         string
	verification *sapi.Verification
	err          error
	verified     bool
}

func (fe *fakeEnvelope) Verify(...any) error {
	fe.verified = true
	return fe.err
}

func (fe *fakeEnvelope) GetVerification() attestation.Verification {
	// The result is only there after verifying
	if !fe.verified || fe.verification == nil {
		return nil
	}
	return fe.verification
}

// signedBy returns an attestation with a valid signature of a GitHub Actions
// workflow (san) run for a repository (source).
func signedBy(name, issuer, san, source string) *fakeEnvelope {
	return &fakeEnvelope{name: name, verification: &sapi.Verification{
		Signature: &sapi.SignatureVerification{
			Verified: true,
			Identities: []*sapi.Identity{{Sigstore: &sapi.IdentitySigstore{
				Issuer: issuer, Identity: san, SourceRepositoryUri: source,
			}}},
		},
	}}
}

func TestTrustedEnvelopes(t *testing.T) {
	t.Parallel()

	badSignature := signedBy("bad-signature", actionsIssuer, testWorkflow+"@refs/tags/v1.0.0", testTriage)
	badSignature.verification.Signature.Verified = false

	newEnvelopes := func() []attestation.Envelope {
		return []attestation.Envelope{
			signedBy("tag", actionsIssuer, testWorkflow+"@refs/tags/v1.0.0", testTriage),
			signedBy("commit", actionsIssuer, testWorkflow+"@1decce633fdb558e821da92c869f44fe0398a6df", testTriage),
			// The reusable workflow called from another repository
			signedBy("other-caller", actionsIssuer, testWorkflow+"@refs/tags/v1.0.0", "https://github.com/mallory/.vexflow"),
			// A workflow of the triage repository itself
			signedBy(
				"own-workflow", actionsIssuer,
				testTriage+"/.github/workflows/other.yaml@refs/heads/main", testTriage,
			),
			// Lookalikes of the reusable workflow
			signedBy("other-org", actionsIssuer, "https://github.com/mallory/actions/.github/workflows/triage.yaml@refs/heads/main", testTriage),
			signedBy("prefixed", actionsIssuer, "https://evil.example/"+testWorkflow+"@refs/tags/v1.0.0", testTriage),
			signedBy("no-ref", actionsIssuer, testWorkflow+"@", testTriage),
			signedBy("other-issuer", testGoogle, testWorkflow+"@refs/tags/v1.0.0", testTriage),
			signedBy("person", testGoogle, testEmail, ""),
			badSignature,
			&fakeEnvelope{name: "unsigned"},
			&fakeEnvelope{name: "verify-error", err: errors.New("no trust root")},
		}
	}
	names := func(envelopes []attestation.Envelope) []string {
		ret := make([]string, 0, len(envelopes))
		for _, env := range envelopes {
			fe, ok := env.(*fakeEnvelope)
			require.True(t, ok)
			ret = append(ret, fe.name)
		}
		return ret
	}

	// By default only the reusable workflow called from the triage repository
	p, err := New(WithOrg(testOrg), WithRepo(testRepo))
	require.NoError(t, err)
	require.Equal(t, []string{"tag", "commit"}, names(trustedEnvelopes(newEnvelopes(), p.signers())))

	// Configured signers replace the default
	p, err = New(WithOrg(testOrg), WithRepo(testRepo), WithTriageSigners("sigstore::"+testGoogle+"::"+testEmail))
	require.NoError(t, err)
	require.Equal(t, []string{"person"}, names(trustedEnvelopes(newEnvelopes(), p.signers())))

	// Any of them is enough
	p, err = New(
		WithOrg(testOrg), WithRepo(testRepo),
		WithTriageSigners(
			"sigstore::"+testGoogle+"::"+testEmail,
			`sigstore(regexp)::https://token\.actions\.githubusercontent\.com::https://github\.com/example/\.vexflow/.*`,
		),
	)
	require.NoError(t, err)
	require.Equal(t, []string{"own-workflow", "person"}, names(trustedEnvelopes(newEnvelopes(), p.signers())))

	// Nothing to trust, nothing returned
	require.Empty(t, trustedEnvelopes(newEnvelopes(), nil))

	_, err = New(WithTriageSigners("not an identity"))
	require.Error(t, err)
}
