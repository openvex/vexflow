// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import "errors"

type fnOption = func(*TriageHandler) error

// DefaultRepoLabelPrefix is the default prefix of the label that marks the
// repository a triage issue is for.
const DefaultRepoLabelPrefix = "repo:"

// DefaultSeverityLabelPrefix is the default prefix of the label that marks
// the severity of the vulnerability of a triage issue.
const DefaultSeverityLabelPrefix = "severity/"

// DefaultTriageAuthor is the account vexflow writes the triage issues and the
// publish notices as: the identity of the token GitHub Actions hands to a
// workflow.
const DefaultTriageAuthor = "github-actions[bot]"

// maxLabelLength is the longest name GitHub takes for a label.
const maxLabelLength = 50

type Options struct {
	// Org/Repo where VexFlow will store the triage processes
	Org  string
	Repo string

	// RepoLabelPrefix is the prefix of the label added to each triage issue to
	// tell which repository it is for. The label is the prefix followed by
	// the repository name (without the organization). Issues are only labeled
	// when the triage repository tracks more than one repository. When empty,
	// issues are never labeled.
	RepoLabelPrefix string

	// SeverityLabelPrefix is the prefix of the label added to each triage
	// issue with the severity of its vulnerability, when the scanner knows
	// it. The label is the prefix followed by the severity (critical, high,
	// medium or low). When empty, issues are not labeled with the severity.
	SeverityLabelPrefix string

	// TriageAuthor is the login of the account vexflow runs as in the triage
	// repository. Only the issues and the publish notices written by it are
	// part of a triage, the ones from any other account are ignored. When
	// empty, DefaultTriageAuthor is used.
	TriageAuthor string

	// Labels
	LabelAffected           string
	LabelNotAffected        string
	LabelFixed              string
	LabelUnderInvestigation string
}

func WithTriageOrg(org string) fnOption {
	return func(th *TriageHandler) error {
		th.options.Org = org
		return nil
	}
}

func WithTriageRepo(repo string) fnOption {
	return func(th *TriageHandler) error {
		th.options.Repo = repo
		return nil
	}
}

// WithRepoLabelPrefix sets the prefix of the label that marks the repository
// a triage issue is for. An empty prefix turns the label off.
func WithRepoLabelPrefix(prefix string) fnOption {
	return func(th *TriageHandler) error {
		th.options.RepoLabelPrefix = prefix
		return nil
	}
}

// WithSeverityLabelPrefix sets the prefix of the label that marks the
// severity of the vulnerability of a triage issue. An empty prefix turns the
// label off.
func WithSeverityLabelPrefix(prefix string) fnOption {
	return func(th *TriageHandler) error {
		th.options.SeverityLabelPrefix = prefix
		return nil
	}
}

// WithTriageAuthor sets the login of the account vexflow runs as in the
// triage repository. Issues and publish notices from any other account are
// ignored.
func WithTriageAuthor(login string) fnOption {
	return func(th *TriageHandler) error {
		if login == "" {
			return errors.New("triage author not set")
		}
		th.options.TriageAuthor = login
		return nil
	}
}
