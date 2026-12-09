// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package v1

type TriageStatus string

const (
	StatusClosed              TriageStatus = "CLOSED"
	StatusWaitingForAsessment TriageStatus = "WAITING_USER"
	StatusWaitingForStatement TriageStatus = "WAITING_STATEMENT"
	StatusWaitingForClose     TriageStatus = "FIN_WAIT"
)

type Triage struct {
	BackendID     string          `json:"backend_id"`
	Vulnerability *Vulnerability  `json:"vulnerability"`
	Branch        *Branch         `json:"branch"`
	Status        TriageStatus    `json:"status"`
	SlashCommands []*SlashCommand `json:"-"`

	// Labels are the labels the triage has in the backend
	Labels []string `json:"-"`
}

func (t *Triage) LastCommand() *SlashCommand {
	if len(t.SlashCommands) == 0 {
		return nil
	}
	return t.SlashCommands[len(t.SlashCommands)-1]
}

type TriageBackend interface {
	ListBranchTriages(*Branch) ([]*Triage, error)
	CreateTriage(*Branch, *Vulnerability) (*Triage, error)
	ReadTriageStatus(*Triage) error

	// RefreshTriage rewrites the description of an open triage with the latest
	// data of its vulnerability. The backend only writes when the description
	// changed and reports if it did.
	RefreshTriage(*Triage, *Vulnerability) (bool, error)

	// LabelTriage adds to a triage the labels the backend is configured to
	// set that it does not have yet. It reports if it had to add any.
	LabelTriage(*Triage) (bool, error)
	AppendPublishNotice(*Triage, *StatementNotice) error
	CloseTriage(*Triage) error
	CloseTriageWithMessage(*Triage, string) error
}
