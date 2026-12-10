// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package manifest

import (
	"strings"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	v02 "github.com/policylabs/collector/predicate/slsa/provenance/v02"
	v10 "github.com/policylabs/collector/predicate/slsa/provenance/v10"
	v11 "github.com/policylabs/collector/predicate/slsa/provenance/v11"
)

// source is a piece of code a build took as input
type source interface {
	GetUri() string
	GetDigest() map[string]string
}

// Provenance is the artifacts manifest in a SLSA provenance attestation.
//
// The attestation connects its subjects, the artifacts of a build, to the
// code they were built from: the resolved dependencies of the build (the
// materials and the config source before SLSA v1). When one of them is the
// commit of the repository asked for, all the subjects were built from it.
type Provenance struct {
	sources  []source
	subjects []attestation.Subject
}

// Artifacts returns the subjects of the attestation when the build it
// describes took the commit of the repository as input.
func (p *Provenance) Artifacts(repository, commit string) ([]*gointoto.ResourceDescriptor, error) {
	repository = normalizeRepository(repository)
	if repository == "" || commit == "" {
		return []*gointoto.ResourceDescriptor{}, nil
	}

	for _, src := range p.sources {
		if normalizeRepository(src.GetUri()) != repository {
			continue
		}
		for _, value := range src.GetDigest() {
			if strings.EqualFold(value, commit) {
				return descriptors(p.subjects), nil
			}
		}
	}
	return []*gointoto.ResourceDescriptor{}, nil
}

// provenanceSources returns the inputs of the build a parsed predicate
// describes. The bool is false when the predicate is not SLSA provenance.
func provenanceSources(parsed any) ([]source, bool) {
	sources := []source{}
	switch prov := parsed.(type) {
	case *v10.Provenance:
		for _, dep := range prov.GetBuildDefinition().GetResolvedDependencies() {
			sources = append(sources, dep)
		}
	case *v11.Provenance:
		for _, dep := range prov.GetBuildDefinition().GetResolvedDependencies() {
			sources = append(sources, dep)
		}
	case *v02.Provenance:
		for _, material := range prov.GetMaterials() {
			sources = append(sources, material)
		}
		if config := prov.GetInvocation().GetConfigSource(); config != nil {
			sources = append(sources, config)
		}
	default:
		return nil, false
	}
	return sources, true
}
