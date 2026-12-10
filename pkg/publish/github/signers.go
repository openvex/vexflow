// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"fmt"
	"regexp"

	sapi "github.com/policylabs/signer/api/v1"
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
