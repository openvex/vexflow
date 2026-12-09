// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"testing"

	vexattestation "github.com/openvex/go-vex/pkg/attestation"
	"github.com/policylabs/attestation"
	"github.com/stretchr/testify/require"
)

// typedStatement is a statement that only knows its predicate type
type typedStatement struct {
	attestation.Statement
	predicateType attestation.PredicateType
}

func (ts *typedStatement) GetPredicateType() attestation.PredicateType {
	return ts.predicateType
}

// typedEnvelope is an attestation of a predicate type
type typedEnvelope struct {
	attestation.Envelope
	statement attestation.Statement
}

func (te *typedEnvelope) GetStatement() attestation.Statement {
	return te.statement
}

func ofType(predicateType string) *typedEnvelope {
	return &typedEnvelope{statement: &typedStatement{
		predicateType: attestation.PredicateType(predicateType),
	}}
}

func TestVexEnvelopes(t *testing.T) {
	t.Parallel()

	official := ofType("https://openvex.dev/ns/v0.2.0")
	unversioned := ofType("https://openvex.dev/ns")

	// The type go-vex writes is among those read
	require.Equal(t, official.statement.GetPredicateType(), vexattestation.PredicateType)

	res := vexEnvelopes([]attestation.Envelope{
		ofType("https://slsa.dev/provenance/v1"),
		official,
		ofType("https://openvex.dev/ns@v0.2.0"),
		ofType("https://openvex.dev/ns/v0.0.1"),
		unversioned,
		ofType(""),
		&typedEnvelope{}, // No statement
	})
	require.Equal(t, []attestation.Envelope{official, unversioned}, res)

	require.Empty(t, vexEnvelopes(nil))
}
