// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/policylabs/attestation"
)

type VexPublisher interface {
	PublishDocument(*vex.VEX) (*StatementNotice, error)
	PublishAttestation(att attestation.Statement) (*StatementNotice, error)
	ReadBranchVEX(*Branch) ([]attestation.Envelope, error)
}
