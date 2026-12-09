// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

type fnOption = func(*TriageHandler) error

// DefaultRepoLabelPrefix is the default prefix of the label that marks the
// repository a triage issue is for.
const DefaultRepoLabelPrefix = "repo:"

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
