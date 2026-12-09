// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	vexattestation "github.com/openvex/go-vex/pkg/attestation"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector"
	bundleenv "github.com/policylabs/collector/envelope/bundle"
	"github.com/policylabs/collector/filters"
	cdgh "github.com/policylabs/collector/repository/github"
	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

func New(funcs ...fnOpt) (*Publisher, error) {
	p := &Publisher{
		Options: Options{},
	}
	for _, fn := range funcs {
		if err := fn(p); err != nil {
			return nil, err
		}
	}
	return p, nil
}

type fnOpt func(*Publisher) error

func WithOrg(org string) fnOpt {
	return func(p *Publisher) error {
		p.Options.Org = org
		return nil
	}
}

func WithRepo(repo string) fnOpt {
	return func(p *Publisher) error {
		p.Options.Repo = repo
		return nil
	}
}

type Publisher struct {
	Options Options
}

type Options struct {
	Repo string
	Org  string

	// TriageSigners are the identities trusted to have signed the statements
	// of the triage, read from the attestations store. When empty,
	// DefaultTriageSigner is the only one.
	TriageSigners []*sapi.Identity
}

func (p *Publisher) PublishDocument(doc *vex.VEX) (*api.StatementNotice, error) {
	return nil, fmt.Errorf("PublishDocument not yet implemented")
}

// PublishAttestation pushes an attested VEX document to the GitHub
// attestations store for the configured repository.
func (p *Publisher) PublishAttestation(att attestation.Statement) (*api.StatementNotice, error) {
	sg := signer.NewSigner()
	data, err := json.Marshal(att)
	if err != nil {
		return nil, fmt.Errorf("marshaling attestation: %w", err)
	}
	signed, err := sg.SignStatementBundle(data)
	if err != nil {
		return nil, fmt.Errorf("signing statement: %w", err)
	}

	// Wrap the signed bundle as an attestation.Envelope so the
	// collector's github driver can upload it. Merge instead of
	// dereferencing to avoid copying the proto message's lock.
	env := &bundleenv.Envelope{}
	proto.Merge(&env.Bundle, signed.Bundle)

	// Build the GitHub attestations driver and store the bundle.
	driver, err := cdgh.New(
		cdgh.WithOwner(p.Options.Org),
		cdgh.WithRepo(p.Options.Repo),
	)
	if err != nil {
		return nil, fmt.Errorf("building github attestations driver: %w", err)
	}
	if err := driver.Store(context.Background(), attestation.StoreOptions{}, []attestation.Envelope{env}); err != nil {
		return nil, fmt.Errorf("uploading attestation: %w", err)
	}

	return &api.StatementNotice{
		Published: time.Now(),
		Location:  fmt.Sprintf("github.com/%s/%s", p.Options.Org, p.Options.Repo),
	}, nil
}

// vexEnvelopes returns the attestations of OpenVEX documents in a list:
// those with one of the predicate types go-vex takes as OpenVEX.
func vexEnvelopes(attestations []attestation.Envelope) []attestation.Envelope {
	types := make(map[attestation.PredicateType]struct{}, len(vexattestation.PredicateTypes))
	for _, t := range vexattestation.PredicateTypes {
		types[t] = struct{}{}
	}
	query := attestation.NewQuery().WithFilter(&filters.PredicateTypeMatcher{
		PredicateTypes: types,
	})
	return query.Run(attestations, attestation.WithMode(attestation.QueryModeOr))
}

func (p *Publisher) ReadBranchVEX(branch *api.Branch) ([]attestation.Envelope, error) {
	if p.Options.Org == "" || p.Options.Repo == "" {
		return nil, errors.New("no repository data set in options")
	}
	// Build the github attestations driver and the collector agent.
	driver, err := cdgh.New(
		cdgh.WithOwner(p.Options.Org),
		cdgh.WithRepo(p.Options.Repo),
	)
	if err != nil {
		return nil, fmt.Errorf("building github attestations driver: %w", err)
	}
	agent, err := collector.New(collector.WithRepository(driver))
	if err != nil {
		return nil, fmt.Errorf("building collector agent: %w", err)
	}
	attestations, err := agent.FetchAttestationsBySubject(context.Background(), []attestation.Subject{
		branch.ToResourceDescriptor(),
	})
	if err != nil {
		return nil, fmt.Errorf("fetching branch attestations: %w", err)
	}

	// Filter attestations to return only the VEX docs.
	vexes := vexEnvelopes(attestations)

	// Only the statements signed by an identity we trust count
	trusted := trustedEnvelopes(vexes, p.signers())
	if len(trusted) != len(vexes) {
		logrus.Warnf(
			"Ignored %d of %d VEX attestations of the branch: not signed by a trusted identity",
			len(vexes)-len(trusted), len(vexes),
		)
	}
	return trusted, nil
}
