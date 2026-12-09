// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package osv

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/google/osv-scanner/v2/pkg/osvscanner"
	"github.com/sirupsen/logrus"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

func New() *Scanner {
	return &Scanner{}
}

type Scanner struct{}

func (s *Scanner) GetBranchVulnerabilities(branch *api.Branch) ([]*api.Vulnerability, error) {
	logrus.Infof("Scanning %s", branch.ClonePath)
	results, err := s.scanBranch(branch)
	if err != nil {
		return nil, err
	}

	vulns, err := s.ingestScanResults(results)
	if err != nil {
		return nil, fmt.Errorf("ingesting results: %w", err)
	}
	return vulns, nil
}

func (s *Scanner) scanBranch(branch *api.Branch) (*models.VulnerabilityResults, error) {
	logrus.Debugf("OSV: Scanning %s", branch.ClonePath)
	scannerAction := osvscanner.ScannerActions{
		DirectoryPaths: []string{branch.ClonePath},
	}

	vulnResult, err := osvscanner.DoScan(scannerAction)
	if err != nil && !errors.Is(err, osvscanner.ErrVulnerabilitiesFound) {
		return nil, fmt.Errorf("scanning source: %w", err)
	}
	return &vulnResult, nil
}

func (s *Scanner) ingestScanResults(results *models.VulnerabilityResults) ([]*api.Vulnerability, error) {
	ret := []*api.Vulnerability{}
	for _, result := range results.Results {
		for i := range result.Packages {
			pkg, err := osvPackageToPackage(&result.Packages[i].Package)
			if err != nil {
				return nil, fmt.Errorf("converting package: %w", err)
			}

			for j := range result.Packages[i].Vulnerabilities {
				// Build the aliases list
				aliases := []string{}
				id := ""
				for _, alias := range result.Packages[i].Vulnerabilities[j].GetAliases() {
					if strings.HasPrefix(alias, "CVE-") && id == "" {
						id = alias
						continue
					}
					aliases = append(aliases, alias)
				}

				if id == "" {
					id = result.Packages[i].Vulnerabilities[j].GetId()
				} else {
					aliases = append(aliases, result.Packages[i].Vulnerabilities[j].GetId())
				}
				ret = append(ret, &api.Vulnerability{
					ID:        id,
					Aliases:   aliases,
					Summary:   result.Packages[i].Vulnerabilities[j].GetSummary(),
					Details:   result.Packages[i].Vulnerabilities[j].GetDetails(),
					Component: pkg,
					Severity: groupSeverity(
						result.Packages[i].Groups, result.Packages[i].Vulnerabilities[j].GetId(),
					),
				})
			}
		}
	}
	return ret, nil
}

// groupSeverity returns the severity of a vulnerability from the group the
// scanner put it in. The scanner groups the records that are aliases of each
// other and scores the group with the highest CVSS score among them, so a
// record with no score of its own (as those of the Go database) gets the one
// of its aliases.
func groupSeverity(groups []models.GroupInfo, id string) api.Severity {
	for i := range groups {
		if !slices.Contains(groups[i].IDs, id) {
			continue
		}
		score, err := strconv.ParseFloat(groups[i].MaxSeverity, 64)
		if err != nil {
			return ""
		}
		return api.SeverityFromScore(score)
	}
	return ""
}

func osvPackageToPackage(opkg *models.PackageInfo) (*api.Package, error) {
	var gov, ptype string
	switch opkg.Ecosystem {
	case "Go":
		if !strings.HasPrefix(opkg.Version, "v") {
			gov = "v"
		}
		ptype = "golang"
	default:
		return nil, fmt.Errorf("unknown package ecosystem %s", opkg.Ecosystem)
	}

	return &api.Package{
		Type:    ptype,
		Name:    opkg.Name,
		Version: opkg.Version,
		Purl:    fmt.Sprintf("pkg:%s/%s@%s%s", ptype, opkg.Name, gov, opkg.Version),
	}, nil
}
