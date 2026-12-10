// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/carabiner-dev/command"
	"github.com/carabiner-dev/command/subject"
	intoto "github.com/in-toto/attestation/go/v1"
	vexattestation "github.com/openvex/go-vex/pkg/attestation"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	api "github.com/openvex/vexflow/pkg/api/v1"
	"github.com/openvex/vexflow/pkg/flow"
	"github.com/openvex/vexflow/pkg/manifest"
	ghpublish "github.com/openvex/vexflow/pkg/publish/github"
	"github.com/openvex/vexflow/pkg/scanner/osv"
	"github.com/openvex/vexflow/pkg/triage/github"
)

type assembleOptions struct {
	repoOptions
	outFileOptions
	products  subject.Options
	manifests []string
	// manifestSigners are the identities trusted to sign the manifests
	manifestSigners []string
	commit          string
	includeBranch   bool
	// underInvestigation adds statements for the untriaged vulnerabilities
	underInvestigation bool
	attest             bool
	sign               bool
}

// productOptions returns the reusable subject options set up to read the
// products of the document: the same values, under a --product flag.
func productOptions() subject.Options {
	opts := subject.Options{}
	opts.Config().Flags["subject"] = command.FlagConfig{
		Short: "p",
		Long:  "product",
		Help:  "additional product of the statements: a digest (algorithm:value) or the path to a file to hash",
	}
	return opts
}

// Validates the options in context with arguments
func (ao *assembleOptions) Validate() error {
	errs := []error{}
	if err := ao.repoOptions.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := ao.outFileOptions.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := ao.products.Validate(); err != nil {
		errs = append(errs, err)
	}
	if _, err := ao.manifestSignerIdentities(); err != nil {
		errs = append(errs, err)
	}
	if len(ao.manifestSigners) > 0 && len(ao.manifests) == 0 {
		errs = append(errs, errors.New("manifest signers set but no manifests to read (--manifest)"))
	}
	// A manifest tells what was built from a commit
	if len(ao.manifests) > 0 && ao.commit == "" {
		errs = append(errs, errors.New("reading artifacts from manifests requires a commit (--commit)"))
	}

	return errors.Join(errs...)
}

// AddFlags adds the subcommands flags
func (ao *assembleOptions) AddFlags(cmd *cobra.Command) {
	ao.repoOptions.AddFlags(cmd)
	ao.outFileOptions.AddFlags(cmd)
	ao.products.AddFlags(cmd)
	cmd.PersistentFlags().BoolVar(
		&ao.attest, "attest", false,
		"write the document as the predicate of an in-toto attestation of the commit, products and branch it is about",
	)
	cmd.PersistentFlags().BoolVar(
		&ao.sign, "sign", false,
		"sign the attestation and write it as a sigstore bundle (implies --attest)",
	)
	cmd.PersistentFlags().BoolVar(
		&ao.includeBranch, "include-branch", false,
		"keep the branch as a product of the statements when a commit or products are set",
	)
	cmd.PersistentFlags().BoolVar(
		&ao.underInvestigation, "under-investigation", true,
		"add an under_investigation statement for each vulnerability found that has no VEX statement yet",
	)
	cmd.PersistentFlags().StringArrayVar(
		&ao.manifests, "manifest", nil,
		"attestations file (SLSA provenance) to read the artifacts built from the commit from, to add them as products",
	)
	cmd.PersistentFlags().StringArrayVar(
		&ao.manifestSigners, "manifest-signer", nil,
		"identity trusted to sign the manifests, repeat for more (default: manifests are not verified)",
	)
	cmd.PersistentFlags().StringVar(
		&ao.commit, "commit", "", "commit of the branch to assemble the document for, named as the product of the statements",
	)
}

// productDescriptors returns the products read from the command line. The
// products given as files are named after them.
func (ao *assembleOptions) productDescriptors() ([]*intoto.ResourceDescriptor, error) {
	descriptors, err := ao.products.ResourceDescriptors()
	if err != nil {
		return nil, fmt.Errorf("reading products: %w", err)
	}
	for i, raw := range ao.products.Subjects {
		if subject.LooksLikeDigest(raw) {
			continue
		}
		descriptors[i].Uri = raw
		descriptors[i].Name = filepath.Base(raw)
	}
	return descriptors, nil
}

// manifestSignerIdentities returns the manifest signers: the identities
// trusted to sign the manifests, parsed from their identity specs.
func (ao *assembleOptions) manifestSignerIdentities() ([]*sapi.Identity, error) {
	signers := make([]*sapi.Identity, 0, len(ao.manifestSigners))
	for _, spec := range ao.manifestSigners {
		id, err := sapi.NewIdentityFromSpec(spec)
		if err != nil {
			return nil, fmt.Errorf("parsing manifest signer identity %q: %w", spec, err)
		}
		signers = append(signers, id)
	}
	return signers, nil
}

// manifestDescriptors returns the artifacts the manifests say were built from
// a commit of a repository. A manifest that names none is an error: it was
// passed to get the artifacts of the commit, and a document that silently
// lacks them would look complete.
func (ao *assembleOptions) manifestDescriptors(repository, commit string) ([]*intoto.ResourceDescriptor, error) {
	signers, err := ao.manifestSignerIdentities()
	if err != nil {
		return nil, err
	}
	if len(ao.manifests) > 0 && len(signers) == 0 {
		logrus.Warn("The signatures of the manifests are not verified, set --manifest-signer to check who signed them")
	}

	artifacts := []*intoto.ResourceDescriptor{}
	for _, path := range ao.manifests {
		manifests, err := manifest.ReadFile(path, signers...)
		if err != nil {
			return nil, err
		}
		found, err := manifest.Artifacts(manifests, repository, commit)
		if err != nil {
			return nil, fmt.Errorf("reading artifacts from %s: %w", path, err)
		}
		if len(found) == 0 {
			return nil, fmt.Errorf(
				"%s names no artifacts built from commit %s of %s", path, commit, repository,
			)
		}
		artifacts = append(artifacts, found...)
	}
	return artifacts, nil
}

func addAssemble(parentCmd *cobra.Command) {
	opts := &assembleOptions{products: productOptions()}
	assembleCommand := &cobra.Command{
		Short: "assemble a build document from branch data",
		Long: `
vexflow assemble: build an OpenVEX document for a commit of a branch

The assemble document gathers all the applicable VEX data for a branch and 
builds an OpenVEX document with all statements that apply to it. This
subcommand is useful to compute the VEX data capturing the exploitability
data of a branch when cutting a release.

By default the last commit of the branch is scanned and the statements in
the document are about the branch. To get statements about something
concrete, name a commit with --commit (a full hash of a commit in the
branch): the code is scanned at that commit and the statements name it as
their product. Artifacts built from the code can be added as products with
--product, as digests or as files to hash.

The artifacts can also be read from a manifest: a document that tells what
was built from the commit. Pass the SLSA provenance attestations of the
build with --manifest (a sigstore bundle, a DSSE envelope or a .jsonl file
of them) and every artifact they say was built from the commit is added as
a product. It is an error if a manifest names none.

Anyone able to hand you a manifest can add artifacts to the document. Set
the identities trusted to sign them with --manifest-signer and only the
manifests one of them signed are read, for example the SLSA attestation
workflow run for the repository:

  --manifest-signer 'sigstore(regexp)::https://token\.actions\.githubusercontent\.com::^https://github\.com/slsa-framework/actions/\.github/workflows/attest_actions\.yml@.*$'

Without it the manifests are not verified: only pass those you trust.

Once a commit or a product is set, the statements are no longer about the
branch. Use --include-branch to keep it as a product next to them.

With --attest the document is written as the predicate of an in-toto
attestation. Its subjects are the commit and all the products (and the
branch, when the statements are about it), whether the statements name them
or not. With --sign the attestation is signed and written as a sigstore
bundle. The signer is whoever runs vexflow: the workflow, when it runs in
GitHub Actions.

A vulnerability found in the code that has no VEX statement yet, because
its triage is not done, gets a statement with the under_investigation
status. This way a document with no statements means one thing: nothing was
found. Turn it off with --under-investigation=false to only get the
statements made in the triage.

To compute  the needed data, vexflow will:

1. Clone the repository and run the configured scanner on the commit

2. Gather all available VEX data

3. Filter the statements applicable to the vulnerabilities still
   present in the codebase.

Once the remaining data has been gathered, a new OpenVEX document will be
generated to STDOUT (or to the path specified by --out).

		`,
		Use:               "assemble",
		Example:           fmt.Sprintf(`%s assemble --repo org/repo --branch=main `, appname),
		SilenceUsage:      false,
		SilenceErrors:     true,
		PersistentPreRunE: initLogging,
		PreRunE: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				if opts.RepoSlug != "" && opts.RepoSlug != args[0] {
					return fmt.Errorf("repository specified twice")
				}
				opts.RepoSlug = args[0]
			}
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
				github.WithTriageAuthor(opts.TriageAuthor),
			)
			if err != nil {
				return fmt.Errorf("creating github backend: %w", err)
			}

			publisher, err := ghpublish.New(
				ghpublish.WithOrg(backendOrg),
				ghpublish.WithRepo(backendRepo),
				ghpublish.WithTriageSigners(opts.TriageSigners...),
			)
			if err != nil {
				return err
			}

			mgr, err := flow.New(
				flow.WithBackend(backend),
				flow.WithScanner(osv.New()),
				flow.WithPublisher(publisher),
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
				// Git prints hashes in lowercase
				TargetCommit: strings.ToLower(opts.commit),
			}

			products, err := opts.productDescriptors()
			if err != nil {
				return err
			}

			// Add the artifacts the manifests connect to the commit. An
			// artifact also given as a product is only added once.
			artifacts, err := opts.manifestDescriptors(branch.Repository, branch.TargetCommit)
			if err != nil {
				return err
			}
			products = manifest.Deduplicate(append(products, artifacts...))

			assembleOpts := &flow.AssembleOptions{
				Subjects:           products,
				IncludeBranch:      opts.includeBranch,
				UnderInvestigation: opts.underInvestigation,
			}
			doc, err := mgr.AssembleBranchDocument(branch, assembleOpts)
			if err != nil {
				return fmt.Errorf("assembling doc: %w", err)
			}

			// Attest and sign before opening the output file, not to leave
			// an empty one behind when it fails.
			var att *vexattestation.Attestation
			var bundle []byte
			if opts.attest || opts.sign {
				att, err = mgr.AttestBranchDocument(doc, branch, assembleOpts)
				if err != nil {
					return fmt.Errorf("attesting doc: %w", err)
				}
			}
			if opts.sign {
				bundle, err = flow.SignAttestation(att)
				if err != nil {
					return err
				}
			}

			var out io.Writer = os.Stdout
			if opts.OutPath != "" {
				f, err := os.Create(opts.OutPath)
				if err != nil {
					return fmt.Errorf("opening output file: %w", err)
				}
				defer f.Close() //nolint:errcheck
				out = f
			}
			switch {
			case bundle != nil:
				_, err = out.Write(append(bundle, '\n'))
				return err
			case att != nil:
				return att.ToJSON(out)
			default:
				return doc.ToJSON(out)
			}
		},
	}
	opts.AddFlags(assembleCommand)
	parentCmd.AddCommand(assembleCommand)
}
