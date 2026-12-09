// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/openvex/vexflow/pkg/triage/github"
)

const (
	repoFlag            = "repo"
	repoLabelPrefixFlag = "repo-label-prefix"
)

type repoOptions struct {
	BranchName      string
	RepoSlug        string
	TriageRepo      string
	RepoLabelPrefix string
	SeverityPrefix  string
	TriageAuthor    string
	TriageSigners   []string
	UseSSH          bool
}

func (to *repoOptions) GetBackendRepo() (backendOrg, backendRepo string, err error) {
	// By default we collect data from .vexflow
	if to.TriageRepo == DefaultBackendRepo {
		org, _, err := github.ParseSlug(to.RepoSlug)
		if err != nil {
			return "", "", fmt.Errorf("parsing repo slug: %w", err)
		}
		backendOrg = org
		backendRepo = DefaultBackendRepo
	} else {
		org, repo, err := github.ParseSlug(to.TriageRepo)
		if err != nil {
			return "", "", fmt.Errorf("parsing triage repo slug: %w", err)
		}
		backendOrg = org
		backendRepo = repo
	}

	return backendOrg, backendRepo, nil
}

func (ro *repoOptions) Validate() error {
	errs := []error{}
	if ro.BranchName == "" {
		errs = append(errs, errors.New("branch name not set"))
	}
	if ro.RepoSlug == "" {
		errs = append(errs, errors.New("repository slug (repo/name) not set "))
	} else if _, _, err := github.ParseSlug(ro.RepoSlug); err != nil {
		errs = append(errs, err)
	}
	if ro.TriageAuthor == "" {
		errs = append(errs, errors.New("triage author not set"))
	}
	return errors.Join(errs...)
}

func (to *repoOptions) AddFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().StringVarP(
		&to.BranchName, "branch", "b", "main", "name of the branch to triage",
	)
	cmd.PersistentFlags().StringVarP(
		&to.RepoSlug, repoFlag, "r", "", "code repository (slug org/name)",
	)

	cmd.PersistentFlags().StringVar(
		&to.TriageRepo, "triage-repo", DefaultBackendRepo, "backend repository to store triage data (slug org/repo)",
	)
	cmd.PersistentFlags().StringVar(
		&to.RepoLabelPrefix, repoLabelPrefixFlag, github.DefaultRepoLabelPrefix,
		"prefix of the label marking the repository of a triage issue (empty to not label)",
	)
	cmd.PersistentFlags().StringVar(
		&to.SeverityPrefix, "severity-label-prefix", github.DefaultSeverityLabelPrefix,
		"prefix of the label marking the severity of the vulnerability of a triage issue (empty to not label)",
	)
	cmd.PersistentFlags().StringVar(
		&to.TriageAuthor, "triage-author", github.DefaultTriageAuthor,
		"account vexflow runs as in the triage repository, issues and notices from others are ignored",
	)
	cmd.PersistentFlags().StringArrayVar(
		&to.TriageSigners, "triage-signer", nil,
		"identity trusted to sign the VEX statements read from the triage repository, repeat for more "+
			"(default: the openvex/actions triage workflow called from the triage repository)",
	)
	cmd.PersistentFlags().BoolVar(
		&to.UseSSH, "ssh", false, "use SSH when cloning",
	)
}
