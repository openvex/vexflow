// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package osv

import (
	"encoding/json"
	"testing"

	cosv "github.com/carabiner-dev/osv/go/osv"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

// scanResults converts results written with our OSV definitions to the model
// the scanner returns, going through their common JSON representation. This
// keeps the tests off the schema bindings the scanner uses internally.
func scanResults(t *testing.T, results *cosv.Results) *models.VulnerabilityResults {
	t.Helper()
	data, err := protojson.Marshal(results)
	require.NoError(t, err)

	ret := &models.VulnerabilityResults{}
	require.NoError(t, json.Unmarshal(data, ret))
	return ret
}

const (
	testAdvisory   = "GHSA-w32m-9786-jp63"
	testGoAdvisory = "GO-2024-3333"
)

func TestIngestScanResults(t *testing.T) {
	t.Parallel()
	results := scanResults(t, &cosv.Results{
		Results: []*cosv.Result{{
			Packages: []*cosv.Result_Package{
				{
					Package: &cosv.Result_Package_Info{Name: "golang.org/x/net", Version: "0.32.0", Ecosystem: "Go"},
					Vulnerabilities: []*cosv.Record{
						{Id: testGoAdvisory, Aliases: []string{"CVE-2024-45338", testAdvisory}},
						// No CVE alias: the vulnerability keeps its own ID.
						{Id: "GO-2025-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}},
					},
				},
				{
					// The second package's only vulnerability has no CVE alias.
					// Looking its ID up by the package index read past the end
					// of the list and panicked.
					Package: &cosv.Result_Package_Info{Name: "golang.org/x/crypto", Version: "0.31.0", Ecosystem: "Go"},
					Vulnerabilities: []*cosv.Record{
						{Id: "GHSA-dddd-eeee-ffff"},
					},
				},
			},
		}},
	})

	// Make sure the fixture made it through the conversion
	require.Len(t, results.Results, 1)
	require.Len(t, results.Results[0].Packages, 2)

	// The scanner scores the groups of aliased records. The Go record has
	// no score of its own and takes the one of its group.
	results.Results[0].Packages[0].Groups = []models.GroupInfo{
		{IDs: []string{testAdvisory, testGoAdvisory}, MaxSeverity: "8.7"},
		{IDs: []string{"GO-2025-0001"}, MaxSeverity: ""},
	}

	vulns, err := New().ingestScanResults(results)
	require.NoError(t, err)
	require.Len(t, vulns, 3)

	require.Equal(t, api.SeverityHigh, vulns[0].Severity)
	require.Empty(t, vulns[1].Severity)
	require.Empty(t, vulns[2].Severity)

	require.Equal(t, "CVE-2024-45338", vulns[0].ID)
	require.Equal(t, []string{testAdvisory, testGoAdvisory}, vulns[0].Aliases)

	require.Equal(t, "GO-2025-0001", vulns[1].ID)
	require.Equal(t, []string{"GHSA-aaaa-bbbb-cccc"}, vulns[1].Aliases)
	require.Equal(t, "pkg:golang/golang.org/x/net@v0.32.0", vulns[1].Component.Purl)

	require.Equal(t, "GHSA-dddd-eeee-ffff", vulns[2].ID)
	require.Equal(t, "pkg:golang/golang.org/x/crypto@v0.31.0", vulns[2].Component.Purl)
}
