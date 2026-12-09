// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"sigs.k8s.io/release-utils/helpers"

	"github.com/openvex/vexflow/internal/config"
	api "github.com/openvex/vexflow/pkg/api/v1"
	"github.com/openvex/vexflow/pkg/flow"
	"github.com/openvex/vexflow/pkg/publish/dir"
	ghpublish "github.com/openvex/vexflow/pkg/publish/github"
	"github.com/openvex/vexflow/pkg/scanner/osv"
	"github.com/openvex/vexflow/pkg/triage/github"
)

const configFlag = "config"

type updateOptions struct {
	repoOptions
	ConfigPath  string
	scan        bool
	publishPath string
}

// Validates the options in context with arguments
func (uo *updateOptions) Validate() error {
	errs := []error{}
	if err := uo.repoOptions.Validate(); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

// AddFlags adds the subcommands flags
func (to *updateOptions) AddFlags(cmd *cobra.Command) {
	to.repoOptions.AddFlags(cmd)
	cmd.PersistentFlags().StringVar(
		&to.publishPath, "publish-path", "", "location to publish VEX documents",
	)
	cmd.PersistentFlags().BoolVar(
		&to.scan, "scan", true, "clone the repo and scan for new vulnerabilities",
	)
	cmd.PersistentFlags().StringVar(
		&to.ConfigPath, configFlag, "vexflow.conf", "optional path to yaml configuration file",
	)
}

// loadConfig reads the configuration file. The default file is optional, but
// a file named in the command line (explicit) must exist. Returns nil when
// there is no configuration file to read.
func (uo *updateOptions) loadConfig(explicit bool) (*config.Data, error) {
	if uo.ConfigPath == "" {
		return nil, nil
	}
	if !helpers.Exists(uo.ConfigPath) {
		if explicit {
			return nil, fmt.Errorf("configuration file %q not found", uo.ConfigPath)
		}
		return nil, nil
	}

	data, err := config.Load(uo.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}
	logrus.Infof("Loaded configuration from %s", uo.ConfigPath)
	return data, nil
}

// applyConfig completes the options with the values of the configuration
// file. Values set in the command line (repoSet for the repository,
// prefixSet for the label prefix) always win over those in the file.
func (uo *updateOptions) applyConfig(data *config.Data, repoSet, prefixSet bool) {
	if data == nil {
		return
	}

	switch {
	case len(data.Repositories) == 0:
	case repoSet:
		if !slices.Contains(data.Repositories, uo.RepoSlug) {
			logrus.Infof(
				"Updating %s as set in the command line, ignoring the repositories in %s",
				uo.RepoSlug, uo.ConfigPath,
			)
		}
	default:
		// TODO(puerco): The config supports a list of repos, the flag just
		// one repo, but this will eventually need more.
		uo.RepoSlug = data.Repositories[0]
		if len(data.Repositories) > 1 {
			logrus.Warnf(
				"%s lists %d repositories but only the first one (%s) is updated",
				uo.ConfigPath, len(data.Repositories), uo.RepoSlug,
			)
		}
	}

	if data.RepoLabelPrefix != nil && !prefixSet {
		uo.RepoLabelPrefix = *data.RepoLabelPrefix
	}
}

func (to *updateOptions) GetBackendRepo() (backendOrg, backendRepo string, err error) {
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

func addUpdate(parentCmd *cobra.Command) {
	opts := &updateOptions{}
	triageCommand := &cobra.Command{
		Short:             "updates all open triage processes running for the branch",
		Use:               "update",
		Example:           fmt.Sprintf(`%s update --repo org/repo --branch=main `, appname),
		SilenceUsage:      false,
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			// The repository can come from the flag or the first argument
			repoSet := cmd.Flags().Changed(repoFlag)
			if len(args) > 0 {
				if repoSet && opts.RepoSlug != args[0] {
					return errors.New("repository specified twice")
				}
				opts.RepoSlug = args[0]
				repoSet = true
			}

			data, err := opts.loadConfig(cmd.Flags().Changed(configFlag))
			if err != nil {
				return err
			}
			opts.applyConfig(data, repoSet, cmd.Flags().Changed(repoLabelPrefixFlag))
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			// Validate the options
			if err := opts.Validate(); err != nil {
				return err
			}

			backendOrg, backendRepo, err := opts.GetBackendRepo()
			if err != nil {
				return err
			}

			// Init the github backend to the triage repository
			backend, err := github.New(
				github.WithTriageOrg(backendOrg),
				github.WithTriageRepo(backendRepo),
				github.WithRepoLabelPrefix(opts.RepoLabelPrefix),
				github.WithSeverityLabelPrefix(opts.SeverityPrefix),
				github.WithTriageAuthor(opts.TriageAuthor),
			)
			if err != nil {
				return fmt.Errorf("creating github backend: %w", err)
			}

			// Create the statement publisher:
			var publisher api.VexPublisher

			// If there is a publish path, we use it. Otherwise we will publish
			// to the github attestations store to the same repo where the triage
			// is going on.
			if opts.publishPath != "" {
				publisher = &dir.Publisher{
					Path: strings.TrimPrefix(opts.publishPath, "file:"),
				}
			} else {
				publisher, err = ghpublish.New(
					ghpublish.WithOrg(backendOrg),
					ghpublish.WithRepo(backendRepo),
					ghpublish.WithTriageSigners(opts.TriageSigners...),
				)
				if err != nil {
					return err
				}
			}

			// Create the flow manager
			mgr, err := flow.New(
				flow.WithBackend(backend),
				flow.WithScanner(osv.New()),
				flow.WithPublisher(publisher),
				flow.WithSSH(opts.UseSSH),
			)
			if err != nil {
				return err
			}

			org, repo, err := github.ParseSlug(opts.RepoSlug)
			if err != nil {
				return err
			}

			branch := &api.Branch{
				Repository: fmt.Sprintf("github.com/%s/%s", org, repo),
				Name:       opts.BranchName,
			}

			// Only clone and scan if set in the options
			if opts.scan {
				return mgr.UpdateBranchFlowWithScan(branch)
			}
			return mgr.UpdateBranchFlow(branch)
		},
	}
	opts.AddFlags(triageCommand)
	parentCmd.AddCommand(triageCommand)
}
