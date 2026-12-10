// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/carabiner-dev/osv/go/osv"
	"github.com/go-git/go-git/v5"
	gointoto "github.com/in-toto/attestation/go/v1"
	vexattestation "github.com/openvex/go-vex/pkg/attestation"
	"github.com/openvex/go-vex/pkg/vex"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/predicate/generic"
	aosv "github.com/policylabs/collector/predicate/osv"
	"github.com/policylabs/collector/statement/intoto"
	"github.com/policylabs/signer"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

// New creates a new flow manager
func New(fn ...initFunc) (*Manager, error) {
	manager := &Manager{
		impl:          &defaultImplementation{},
		Branches:      []*api.Branch{},
		scanner:       nil,
		triageBackend: nil,
	}

	for _, f := range fn {
		if err := f(manager); err != nil {
			return nil, err
		}
	}
	return manager, nil
}

type Options struct {
	UseSSH bool
}

// Manager is the main object. It handles the lifecycle of a vulnerability's
// impact on a project
type Manager struct {
	Options       Options
	impl          managerImplementation
	Branches      []*api.Branch
	scanner       api.Scanner
	triageBackend api.TriageBackend
	publisher     api.VexPublisher
}

// CreateTriage opens a new triage process a vulnerability in the specified branch
func (mgr *Manager) CreateTriage(branch *api.Branch, vuln *api.Vulnerability) (*api.Triage, error) {
	return mgr.impl.CreateTriage(mgr.triageBackend, branch, vuln)
}

// deleteTempClones removes the temporary data from the cloned branches
func deleteTempClones(branches []*api.Branch) {
	for _, b := range branches {
		if b.ClonePath != "" {
			if err := os.RemoveAll(b.ClonePath); err != nil {
				logrus.Error(err)
			}
		}
	}
}

// UpdateBranchFlowWithScan updates the flows open at the repository and creates
// new ones based on the latest vulnerability reports available.
func (mgr *Manager) UpdateBranchFlowWithScan(branch *api.Branch) error {
	// Ensure clones
	if err := mgr.impl.EnsureBranchClones(&mgr.Options, []*api.Branch{branch}); err != nil {
		return fmt.Errorf("ensuring up to date clones: %w", err)
	}
	defer deleteTempClones([]*api.Branch{branch})

	// Extract current vulnerabilities
	vulns, err := mgr.impl.ScanVulnerabilities(mgr.scanner, branch)
	if err != nil {
		return fmt.Errorf("checking for vulnerabilities: %w", err)
	}
	logrus.Infof("%d vulnerabilities found in branch", len(vulns))

	// Fetch branch vexes for any vulnerabilities found
	vexAttestations, err := mgr.impl.FetchBranchVexes(mgr.publisher, branch)
	if err != nil {
		return fmt.Errorf("fetching VEX data: %w", err)
	}
	logrus.Infof("%d preexisting VEX documents found", len(vexAttestations))

	vexes, err := mgr.impl.ExtractVexDocuments(&mgr.Options, vexAttestations)
	if err != nil {
		return fmt.Errorf("extracting VEX data: %w", err)
	}

	// Suppress any open vulns with the VEX data:
	vulns, err = mgr.impl.SuppressVulnerabilities(&mgr.Options, branch, vexes, vulns)
	if err != nil {
		return fmt.Errorf("suppressing vulnerabilities: %w", err)
	}
	logrus.Infof("%d vulnerabilities after suppressing with VEX", len(vulns))

	triages, err := mgr.impl.ListBranchTriages(mgr.triageBackend, branch)
	if err != nil {
		return fmt.Errorf("listing open triage processes: %w", err)
	}

	// Update the open triage cases
	newTriages, err := mgr.impl.OpenNewTriages(mgr.triageBackend, branch, vulns, triages)
	if err != nil {
		return fmt.Errorf("opening new triage processes: %w", err)
	}

	// Rewrite the open triages when the data we show in them changed
	refreshed, err := mgr.impl.RefreshTriages(mgr.triageBackend, vulns, triages)
	if err != nil {
		return fmt.Errorf("refreshing open triage processes: %w", err)
	}
	logrus.Infof("Updated the description of %d open triage processes", refreshed)

	// Label after refreshing: the severity labels need the scan data
	if err := mgr.labelTriages(triages); err != nil {
		return err
	}

	// TODO(puerco): Here any vulns that disappeared that have a triage
	// need to be closed.

	logrus.Infof("Created %d new triage processes for new vulnerabilities", len(newTriages))

	waitAssessment, waitStatement, waitClose := mgr.impl.ClassifyTriages(triages)
	logrus.Infof(
		"Triage Status: [%d+%d To Assess] [%d To VEX] [%d To Close]",
		len(waitAssessment), len(newTriages), len(waitStatement), len(waitClose),
	)

	if err := mgr.impl.CloseRedundantTriages(mgr.triageBackend, vulns, waitAssessment); err != nil {
		return fmt.Errorf("closing redundant triages: %w", err)
	}

	if err := mgr.PublishStatements(waitStatement); err != nil {
		return fmt.Errorf("publishing statements: %w", err)
	}

	if err := mgr.CloseOpenTriages(waitClose); err != nil {
		return fmt.Errorf("closing completed triages: %w", err)
	}

	return nil
}

func (mgr *Manager) ListBranchTriages(branch *api.Branch) ([]*api.Triage, error) {
	return mgr.triageBackend.ListBranchTriages(branch)
}

func (mgr *Manager) ListOpenBranchTriages(branch *api.Branch) ([]*api.Triage, error) {
	triages, err := mgr.triageBackend.ListBranchTriages(branch)
	if err != nil {
		return nil, err
	}

	ret := []*api.Triage{}
	for _, t := range triages {
		if t.Status != api.StatusClosed {
			ret = append(ret, t)
		}
	}

	return ret, nil
}

func (mgr *Manager) UpdateBranchFlow(branch *api.Branch) error {
	triages, err := mgr.triageBackend.ListBranchTriages(branch)
	if err != nil {
		return err
	}

	if err := mgr.labelTriages(triages); err != nil {
		return err
	}

	// Classify the triages depending on their status
	waitAssessment, waitStatement, waitClose := mgr.impl.ClassifyTriages(triages)
	logrus.Infof(
		"Triage Status: [%d To Assess] [%d To VEX] [%d To Close]",
		len(waitAssessment), len(waitStatement), len(waitClose),
	)

	if err := mgr.PublishStatements(waitStatement); err != nil {
		return fmt.Errorf("publishing statements: %w", err)
	}

	if err := mgr.CloseOpenTriages(waitClose); err != nil {
		return fmt.Errorf("closing completed triages: %w", err)
	}

	return nil
}

// labelTriages adds any missing labels to the triages
func (mgr *Manager) labelTriages(triages []*api.Triage) error {
	labeled, err := mgr.impl.LabelTriages(mgr.triageBackend, triages)
	if err != nil {
		return fmt.Errorf("labeling triage processes: %w", err)
	}
	logrus.Infof("Added missing labels to %d triage processes", labeled)
	return nil
}

func (mgr *Manager) CloseOpenTriages(triages []*api.Triage) error {
	errs := []error{}
	for _, t := range triages {
		if err := mgr.triageBackend.CloseTriage(t); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// PublishStatements generates the VEX documents for the open triages
// and releases them using the configured publisher.
func (mgr *Manager) PublishStatements(triages []*api.Triage) error {
	// No triages, noop.
	if len(triages) == 0 {
		return nil
	}

	statement, err := mgr.impl.TriagesToAttestation(triages)
	if err != nil {
		return fmt.Errorf("generating VEX document: %w", err)
	}

	// Publish the document using the configured publisher
	notice, err := mgr.publisher.PublishAttestation(statement)
	if err != nil {
		return fmt.Errorf("publishing document: %w", err)
	}

	errs := []error{}
	for _, t := range triages {
		if err := mgr.triageBackend.AppendPublishNotice(t, notice); err != nil {
			errs = append(errs, err)
			continue
		}

		// Statements that don't conclude the triage (under_investigation)
		// send it back to wait for the final assessment.
		if cmd := t.LastCommand(); cmd != nil && cmd.KeepsTriageOpen() {
			t.Status = api.StatusWaitingForAsessment
			continue
		}

		// Close the triage now that the notice is published
		if err := mgr.triageBackend.CloseTriage(t); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func (m *Manager) ScanBranchCode(branch *api.Branch) ([]*api.Vulnerability, error) {
	return m.impl.ScanVulnerabilities(m.scanner, branch)
}

// VulnsToAttestation reads a list of vulnerabilities and generates a
func (m *Manager) VulnsToAttestation(subject *gointoto.ResourceDescriptor, vulns []*api.Vulnerability) (attestation.Statement, error) {
	osvResults, err := m.VulnsToOSV(vulns)
	if err != nil {
		return nil, fmt.Errorf("generating OSV report: %w", err)
	}

	osvResults.Results[0].Source = &osv.Result_Source{
		Path: subject.GetUri(),
		Type: "repository",
	}

	// Marshal the json output here
	osvJSON, err := protojson.Marshal(osvResults)
	if err != nil {
		return nil, fmt.Errorf("marshaling json data: %w", err)
	}

	predicate := &generic.Predicate{
		Type:   aosv.PredicateType,
		Parsed: osvResults,
		Data:   osvJSON,
	}

	s := intoto.NewStatement(
		intoto.WithSubject(subject),
		intoto.WithPredicate(predicate),
	)

	return s, nil
}

// VulnsToOSV reads a list of vulnerabilities and returns a list of results
// formateed in the results set from OSV scanner. Note that this only creates
// the list, the results origin does not get populated.
func (m *Manager) VulnsToOSV(vulns []*api.Vulnerability) (*osv.Results, error) {
	results := osv.Results{
		Date: timestamppb.Now(),
		Results: []*osv.Result{
			{
				Packages: []*osv.Result_Package{},
			},
		},
	}

	pmap := map[string]*osv.Result_Package{}

	for _, v := range vulns {
		key := v.Component.Type + "::" + v.Component.Name

		// If we haven't seen this package, add an entry to the map
		if _, ok := pmap[key]; !ok {
			pmap[key] = &osv.Result_Package{
				Package: &osv.Result_Package_Info{
					Name:      v.Component.Name,
					Version:   v.Component.Version,
					Ecosystem: v.Component.Type,
				},
				Vulnerabilities: []*osv.Record{},
			}
		}

		// Add the vuln recors
		rec := &osv.Record{
			SchemaVersion: osv.Version,
			Id:            v.ID,
			// Modified:         &timestamppb.Timestamp{},
			// Published:        &timestamppb.Timestamp{},
			// Withdrawn:        &timestamppb.Timestamp{},
			Aliases: v.Aliases,
			Summary: v.Summary,
			Details: v.Details,
			// Severity:         []*osv.Severity{},
			Affected: []*osv.Affected{
				{
					Versions: []string{v.Component.Version},
					Package: &osv.Package{
						Ecosystem: v.Component.Type,
						Name:      v.Component.Name,
						Purl:      v.ComponentPurl(),
					},
				},
			},
		}
		pmap[key].Vulnerabilities = append(pmap[key].Vulnerabilities, rec)
	}

	for _, packageVulns := range pmap {
		results.Results[0].Packages = append(results.Results[0].Packages, packageVulns)
	}

	return &results, nil
}

// LocalRepoToResourceDescriptor reads a local repository and returns the
func (m *Manager) LocalRepoToResourceDescriptor(path string) (*gointoto.ResourceDescriptor, error) {
	url, err := getLocalRepoRemoteURL(path)
	if err != nil {
		return nil, fmt.Errorf("reading remote: %w", err)
	}

	branchName, err := getLocalRepoBranch(path)
	if err != nil {
		return nil, fmt.Errorf("reading repo branch: %w", err)
	}

	// Normalize the URL
	url = strings.TrimSuffix(url, ".git")
	if strings.HasPrefix(url, "git@") {
		url = strings.Replace(url, ":", "/", 1)
		url = strings.TrimPrefix(url, "git@")
	}
	url = strings.TrimPrefix(url, "https://")

	branch := &api.Branch{
		Repository: url,
		Name:       branchName,
		ClonePath:  path,
	}

	return branch.ToResourceDescriptor(), nil
}

func getLocalRepoBranch(path string) (string, error) {
	repo, err := git.PlainOpen(path)
	if err != nil {
		return "", fmt.Errorf("opening local repository: %w", err)
	}
	head, err := repo.Head()
	if err != nil {
		return "", err
	}

	return head.Name().Short(), nil
}

// getLocalRepoRemoteURL reads a local repo clone and tries to guess
// the url of the main remote
func getLocalRepoRemoteURL(path string) (string, error) {
	repo, err := git.PlainOpen(path)
	if err != nil {
		return "", fmt.Errorf("opening local repository: %w", err)
	}
	remotes, err := repo.Remotes()
	if err != nil {
		return "", fmt.Errorf("reading repo remotes: %w", err)
	}
	if len(remotes) == 0 {
		p, err := filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("computing path: %w", err)
		}
		return "file:" + p, nil
	}
	var remoteUrl, firstUrl string
	for _, remote := range remotes {
		if remote.Config() == nil {
			continue
		}
		if len(remote.Config().URLs) == 0 {
			continue
		}

		if firstUrl == "" {
			firstUrl = remote.Config().URLs[0]
		}
		if remote.Config().Name == "origin" && remoteUrl == "" {
			remoteUrl = remote.Config().URLs[0]
		}
		if remote.Config().Name == "upstream" {
			remoteUrl = remote.Config().URLs[0]
		}
	}
	if remoteUrl == "" {
		remoteUrl = firstUrl
	}
	return remoteUrl, nil
}

// ScanRemoteBranch clones a remote repo, scans for vulnerabilities and remove
// the local copy
func (mgr *Manager) ScanRemoteBranch(branch *api.Branch) ([]*api.Vulnerability, error) {
	// Ensure clones
	if err := mgr.impl.EnsureBranchClones(&mgr.Options, []*api.Branch{branch}); err != nil {
		return nil, fmt.Errorf("ensuring up to date clones: %w", err)
	}
	defer deleteTempClones([]*api.Branch{branch})

	// Extract current vulnerabilities
	vulns, err := mgr.impl.ScanVulnerabilities(mgr.scanner, branch)
	if err != nil {
		return nil, fmt.Errorf("checking for vulnerabilities: %w", err)
	}
	return vulns, nil
}

// AssembleOptions control how the document of a branch is assembled
type AssembleOptions struct {
	// Subjects are added as products to the statements, after the commit.
	// They are the artifacts built from the code.
	Subjects []*gointoto.ResourceDescriptor

	// IncludeBranch keeps the branch as a product of the statements when
	// they have something more concrete to talk about: the target commit of
	// the branch or subjects.
	IncludeBranch bool

	// UnderInvestigation adds a statement with the under_investigation
	// status for each vulnerability found that no statement talks about:
	// those not triaged yet. Without it they are left out, and a document
	// with no statements can mean that nothing was found or that nothing
	// has been assessed.
	UnderInvestigation bool
}

// includesBranch returns true when the document of the branch talks about
// the branch itself: when the options ask for it or when there is nothing
// more concrete, a target commit or subjects.
func (opts *AssembleOptions) includesBranch(branch *api.Branch) bool {
	return opts.IncludeBranch || (branch.TargetCommit == "" && len(opts.Subjects) == 0)
}

// AttestBranchDocument wraps a document assembled for a branch in an in-toto
// attestation. Its subjects are everything the document is about: the target
// commit of the branch and all the subjects in the options, whether the
// statements of the document name them or not, even when it has none. The
// branch is a subject under the same rule that makes it a product.
func (mgr *Manager) AttestBranchDocument(
	doc *vex.VEX, branch *api.Branch, opts *AssembleOptions,
) (*vexattestation.Attestation, error) {
	if doc == nil {
		return nil, errors.New("no document to attest")
	}
	if opts == nil {
		opts = &AssembleOptions{}
	}

	subjects := []*gointoto.ResourceDescriptor{}
	if opts.includesBranch(branch) {
		subjects = append(subjects, branch.ToResourceDescriptor())
	}
	if commit := branch.CommitResourceDescriptor(); commit != nil {
		subjects = append(subjects, commit)
	}
	subjects = append(subjects, opts.Subjects...)

	return attestDocument(doc, subjects)
}

// attestDocument wraps a VEX document in an in-toto attestation with the
// subjects passed. go-vex builds the attestation. The subjects are handed to
// it and not imported from the products of the statements, which would miss
// those no statement names. Adding them checks they all have a digest.
func attestDocument(doc *vex.VEX, subjects []*gointoto.ResourceDescriptor) (*vexattestation.Attestation, error) {
	if doc == nil {
		return nil, errors.New("no document to attest")
	}
	att, err := vexattestation.NewWithError(
		vexattestation.WithPredicate(doc),
		vexattestation.WithImportProducts(false),
	)
	if err != nil {
		return nil, fmt.Errorf("building attestation: %w", err)
	}
	if err := att.AddSubjects(subjects); err != nil {
		return nil, fmt.Errorf("adding attestation subjects: %w", err)
	}
	return att, nil
}

// SignAttestation signs an attestation and returns it wrapped in a sigstore
// bundle, in JSON. The signer is whoever runs vexflow: in a GitHub Actions
// workflow, the identity of the workflow.
func SignAttestation(att *vexattestation.Attestation) ([]byte, error) {
	data, err := json.Marshal(att)
	if err != nil {
		return nil, fmt.Errorf("marshaling attestation: %w", err)
	}
	signed, err := signer.NewSigner().SignStatementBundle(data)
	if err != nil {
		return nil, fmt.Errorf("signing attestation: %w", err)
	}
	bundle, err := protojson.Marshal(signed.Bundle)
	if err != nil {
		return nil, fmt.Errorf("marshaling bundle: %w", err)
	}
	return bundle, nil
}

// setStatementProducts sets what the statements, written during the triage
// for the branch, talk about: the target commit of the branch, when it has
// one, followed by the subjects (the artifacts built from the code). When
// there is neither, the statements are about the branch. The branch is also
// a product, the first one, when the options ask to include it. The
// subcomponents of each statement are kept.
func setStatementProducts(statements []*vex.Statement, branch *api.Branch, opts *AssembleOptions) {
	if opts == nil {
		opts = &AssembleOptions{}
	}
	subjects := opts.Subjects
	commit := branch.CommitVexComponent()

	components := []*vex.Component{}
	if opts.includesBranch(branch) {
		components = append(components, branch.ToVexComponent())
	}
	if commit != nil {
		components = append(components, commit)
	}

	for _, subj := range subjects {
		nprod := &vex.Component{
			ID:     subj.GetUri(),
			Hashes: map[vex.Algorithm]vex.Hash{},
		}

		// TODO(puerco): Add support for identifiers and parse name

		for algo, hash := range subj.GetDigest() {
			switch algo {
			case gointoto.AlgorithmSHA256.String():
				nprod.Hashes[vex.SHA256] = vex.Hash(hash)
			case gointoto.AlgorithmSHA1.String():
				nprod.Hashes[vex.SHA1] = vex.Hash(hash)
			case gointoto.AlgorithmSHA512.String():
				nprod.Hashes[vex.SHA512] = vex.Hash(hash)
			default:
				continue
			}
		}
		components = append(components, nprod)
	}

	for _, s := range statements {
		var subcomponents []vex.Subcomponent
		if len(s.Products) > 0 {
			subcomponents = s.Products[0].Subcomponents
		}

		products := make([]vex.Product, 0, len(components))
		for _, comp := range components {
			products = append(products, vex.Product{
				Component:     *comp,
				Subcomponents: slices.Clone(subcomponents),
			})
		}
		s.Products = products
	}
}

// underInvestigation returns a statement with the under_investigation status
// for each of the vulnerabilities that none of the statements talks about,
// by any of its identifiers. A vulnerability reported in more than one
// package gets one statement, with all of them as subcomponents. The
// statements have no timestamp: they take that of their document.
func underInvestigation(statements []*vex.Statement, vulns []*api.Vulnerability) []*vex.Statement {
	covered := func(vuln *api.Vulnerability) bool {
		ids := append([]string{vuln.ID}, vuln.Aliases...)
		for _, s := range statements {
			if s == nil {
				continue
			}
			if slices.ContainsFunc(ids, s.Vulnerability.Matches) {
				return true
			}
		}
		return false
	}

	ret := []*vex.Statement{}
	byID := map[string]*vex.Statement{}
	for _, vuln := range vulns {
		if vuln == nil || vuln.ID == "" || covered(vuln) {
			continue
		}
		s, ok := byID[vuln.ID]
		if !ok {
			s = &vex.Statement{
				Vulnerability: *vuln.ToVex(),
				Status:        vex.StatusUnderInvestigation,
				// The products are set when assembling, only the
				// subcomponents are kept.
				Products: []vex.Product{{}},
			}
			byID[vuln.ID] = s
			ret = append(ret, s)
		}

		comp := vuln.VexComponent()
		if comp == nil {
			continue
		}
		if !slices.ContainsFunc(s.Products[0].Subcomponents, func(sc vex.Subcomponent) bool {
			return sc.ID == comp.ID
		}) {
			s.Products[0].Subcomponents = append(s.Products[0].Subcomponents, vex.Subcomponent{Component: *comp})
		}
	}
	return ret
}

// AssembleBranchDocument gathers all VEX data applicable to vulnerabilities
// present in the branch. When the branch has a target commit, the code is
// scanned at that commit and the statements of the document are about it.
// Without one the last commit is scanned. The subjects in the options are
// added to the statements as products, and the statements are only about the
// branch when there is no commit or subjects, or the options say so. This is
// intended to be run at build time, to compile all exploitability data for
// the project.
//
// The vulnerabilities found that have no statement are left out, or added as
// under investigation when the options say so.
func (mgr *Manager) AssembleBranchDocument(branch *api.Branch, opts *AssembleOptions) (*vex.VEX, error) {
	// Ensure clones
	if err := mgr.impl.EnsureBranchClones(&mgr.Options, []*api.Branch{branch}); err != nil {
		return nil, fmt.Errorf("ensuring up to date clones: %w", err)
	}
	defer deleteTempClones([]*api.Branch{branch})

	// Extract current vulnerabilities
	vulns, err := mgr.impl.ScanVulnerabilities(mgr.scanner, branch)
	if err != nil {
		return nil, fmt.Errorf("checking for vulnerabilities: %w", err)
	}
	logrus.Infof("%d vulnerabilities found in branch", len(vulns))

	// Fetch branch vexes for any vulnerabilities found
	vexAttestations, err := mgr.impl.FetchBranchVexes(mgr.publisher, branch)
	if err != nil {
		return nil, fmt.Errorf("fetching VEX data: %w", err)
	}
	logrus.Infof("%d preexisting VEX documents found", len(vexAttestations))

	vexes, err := mgr.impl.ExtractVexDocuments(&mgr.Options, vexAttestations)
	if err != nil {
		return nil, fmt.Errorf("extracting VEX data: %w", err)
	}

	statements, err := mgr.impl.FilterApplicableStatements(vexes, vulns)
	if err != nil {
		return nil, fmt.Errorf("filtering statements: %w", err)
	}

	if opts != nil && opts.UnderInvestigation {
		pending := underInvestigation(statements, vulns)
		if len(pending) > 0 {
			logrus.Infof("%d vulnerabilities with no VEX statement marked as under investigation", len(pending))
		}
		statements = append(statements, pending...)
	}

	setStatementProducts(statements, branch, opts)

	doc, err := mgr.impl.BuildDocument(&mgr.Options, statements)
	if err != nil {
		return doc, fmt.Errorf("building document: %w", err)
	}

	return doc, nil
}
