// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"fmt"
	"regexp"

	"github.com/policylabs/attestation"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/sirupsen/logrus"
)

const (
	// actionsIssuer is the issuer of the tokens of GitHub Actions workflows.
	actionsIssuer = "https://token.actions.githubusercontent.com"

	// DefaultSignerWorkflow is the reusable workflow that runs the triage
	// and signs the statements.
	DefaultSignerWorkflow = "openvex/actions/.github/workflows/triage.yaml"
)

// DefaultTriageSigner returns the identity vexflow expects in the statements of a
// triage repository when no other is configured: the triage reusable
// workflow, at any ref, called from a workflow of the triage repository.
func DefaultTriageSigner(org, repo string) *sapi.Identity {
	return &sapi.Identity{
		Sigstore: &sapi.IdentitySigstore{
			IssuerMatch: &sapi.StringMatcher{Kind: &sapi.StringMatcher_Exact{Exact: actionsIssuer}},
			IdentityMatch: &sapi.StringMatcher{Kind: &sapi.StringMatcher_Regex{
				Regex: regexp.QuoteMeta("https://github.com/"+DefaultSignerWorkflow+"@") + ".+",
			}},
			SourceRepositoryUriMatch: &sapi.StringMatcher{Kind: &sapi.StringMatcher_Exact{
				Exact: fmt.Sprintf("https://github.com/%s/%s", org, repo),
			}},
		},
	}
}

// WithTriageSigners sets the triage signers: the identities trusted to have
// signed the statements of the triage, read from the attestations store.
// They are identity specs, for example:
//
//	sigstore::https://accounts.google.com::someone@example.com
//	sigstore(regexp)::https://token\.actions\.githubusercontent\.com::https://github\.com/org/repo/.*
//
// When none is set, the statements must be signed by DefaultTriageSigner.
func WithTriageSigners(specs ...string) fnOpt {
	return func(p *Publisher) error {
		for _, spec := range specs {
			id, err := sapi.NewIdentityFromSpec(spec)
			if err != nil {
				return fmt.Errorf("parsing triage signer identity %q: %w", spec, err)
			}
			p.Options.TriageSigners = append(p.Options.TriageSigners, id)
		}
		return nil
	}
}

// signers returns the identities trusted to sign the statements
func (p *Publisher) signers() []*sapi.Identity {
	if len(p.Options.TriageSigners) > 0 {
		return p.Options.TriageSigners
	}
	return []*sapi.Identity{DefaultTriageSigner(p.Options.Org, p.Options.Repo)}
}

// trustedEnvelopes verifies the signatures of the attestations and returns
// those signed by one of the signers. Anyone able to write to the
// attestations store can add statements to it, so the rest are dropped:
// unsigned, with signatures that don't verify or signed by someone else.
func trustedEnvelopes(envelopes []attestation.Envelope, signers []*sapi.Identity) []attestation.Envelope {
	trusted := make([]attestation.Envelope, 0, len(envelopes))
	for i, env := range envelopes {
		if err := env.Verify(); err != nil {
			logrus.Warnf("Ignoring VEX attestation #%d: verifying its signature: %v", i, err)
			continue
		}

		verification := env.GetVerification()
		if verification == nil || !verification.GetVerified() {
			logrus.Warnf("Ignoring VEX attestation #%d: it has no valid signature", i)
			continue
		}

		matched := false
		for _, id := range signers {
			if verification.MatchesIdentity(id) {
				matched = true
				break
			}
		}
		if !matched {
			logrus.Warnf("Ignoring VEX attestation #%d: signed by %s", i, signerNames(verification))
			continue
		}
		trusted = append(trusted, env)
	}
	return trusted
}

// signerNames returns the signers of a verified attestation, to log them
func signerNames(verification attestation.Verification) string {
	v, ok := verification.(*sapi.Verification)
	if !ok {
		return "an untrusted identity"
	}
	names := ""
	for _, id := range v.GetSignature().GetIdentities() {
		if names != "" {
			names += ", "
		}
		names += id.Principal()
	}
	if names == "" {
		return "an untrusted identity"
	}
	return names + ", which is not a trusted signer"
}
