// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openvex/discovery/pkg/discovery"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/policylabs/attestation"
	bundleenv "github.com/policylabs/collector/envelope/bundle"
	cdgh "github.com/policylabs/collector/repository/github"
	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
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

// ReadBranchVEX returns the attestations of the VEX documents of a branch
// in the attestations store of the repository. The discovery agent fetches
// them, verifies their signatures and only returns those signed by one of
// the triage signers: anyone able to write to the store can add statements
// to it.
func (p *Publisher) ReadBranchVEX(branch *api.Branch) ([]attestation.Envelope, error) {
	if p.Options.Org == "" || p.Options.Repo == "" {
		return nil, errors.New("no repository data set in options")
	}
	driver, err := cdgh.New(
		cdgh.WithOwner(p.Options.Org),
		cdgh.WithRepo(p.Options.Repo),
	)
	if err != nil {
		return nil, fmt.Errorf("building github attestations driver: %w", err)
	}

	agent := discovery.NewAgent()
	agent.AddRepository(driver)
	agent.AddTrustedSigner(p.signers()...)

	vexes, err := agent.ProbeSubjectEnvelopes(branch.ToResourceDescriptor())
	if err != nil {
		return nil, fmt.Errorf("fetching branch attestations: %w", err)
	}
	return vexes, nil
}
