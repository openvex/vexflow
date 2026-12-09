// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	gogithub "github.com/google/go-github/v60/github"
	"github.com/stretchr/testify/require"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

const testVulnID = "CVE-2025-0001"

func TestRefreshTriage(t *testing.T) {
	t.Parallel()

	branch := &api.Branch{Repository: testRepository, Name: testBranchName}
	newVuln := func() *api.Vulnerability {
		return &api.Vulnerability{
			ID:        testVulnID,
			Aliases:   []string{testVulnID, "GHSA-aaaa-bbbb-cccc"},
			Summary:   "Something is wrong",
			Component: &api.Package{Purl: "pkg:golang/example.com/lib@v1.0.0"},
		}
	}

	current, err := (&TriageHandler{}).generateIssueBody(branch, newVuln())
	require.NoError(t, err)

	manyTitle := generateIssueTitle(branch, newVuln(), true)
	require.Equal(t, testVulnID+" in example/project@main: VEX Exploitability Triage", manyTitle)
	singleTitle := generateIssueTitle(branch, newVuln(), false)
	require.Equal(t, testVulnID+": VEX Exploitability Triage", singleTitle)

	// Repositories with triages in the triage repository
	single := []string{testRepository}
	many := []string{testRepository, testOtherRepository}
	require.Contains(t, current, "branch of [example/project](https://github.com/example/project)")

	noChange := func(*api.Vulnerability) {}
	for _, tc := range []struct {
		name        string
		repos       []string
		expectTitle string
		storedTitle string
		stored      string
		mutate      func(*api.Vulnerability)
		newTitle    bool
		newBody     bool
	}{
		{"unchanged", many, manyTitle, manyTitle, current, noChange, false, false},
		{"unchanged-crlf", many, manyTitle, manyTitle, strings.ReplaceAll(current, "\n", "\r\n"), noChange, false, false},
		{"unchanged-trimmed", many, manyTitle, manyTitle, strings.TrimSpace(current), noChange, false, false},
		{"visible-data-changed", many, manyTitle, manyTitle, current, func(v *api.Vulnerability) { v.Summary = "A better summary" }, false, true},
		{"hidden-data-changed", many, manyTitle, manyTitle, current, func(v *api.Vulnerability) { v.Aliases = append(v.Aliases, "GO-2025-0001") }, false, true},
		{"body-tampered", many, manyTitle, manyTitle, "nothing to see here", noChange, false, true},
		{"single-to-many", many, manyTitle, singleTitle, current, noChange, true, false},
		{"title-and-body", many, manyTitle, "something else", "nothing to see here", noChange, true, true},
		{"single-unchanged", single, singleTitle, singleTitle, current, noChange, false, false},
		{"single-no-triages-yet", []string{}, singleTitle, singleTitle, current, noChange, false, false},
		{"single-named", single, singleTitle, manyTitle, current, noChange, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var edited *gogithub.IssueRequest
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/repos/example/.vexflow/issues/7" {
					http.NotFound(w, r)
					return
				}
				title, body := tc.storedTitle, tc.stored
				if r.Method == http.MethodPatch {
					data, err := io.ReadAll(r.Body)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					req := &gogithub.IssueRequest{}
					if err := json.Unmarshal(data, req); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					edited = req
				}
				if err := json.NewEncoder(w).Encode(&gogithub.Issue{
					Number: gogithub.Int(7), Title: &title, Body: &body,
				}); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
				}
			}))
			defer server.Close()

			client := gogithub.NewClient(server.Client())
			client.BaseURL, err = url.Parse(server.URL + "/")
			require.NoError(t, err)

			th := &TriageHandler{
				options: Options{Org: testTriageOrg, Repo: testTriageRepo},
				client:  client,
				repos:   map[string]struct{}{},
			}
			for _, repo := range tc.repos {
				th.repos[repo] = struct{}{}
			}

			vuln := newVuln()
			tc.mutate(vuln)
			expected, err := th.generateIssueBody(branch, vuln)
			require.NoError(t, err)

			updated, err := th.RefreshTriage(&api.Triage{BackendID: "7", Branch: branch}, vuln)
			require.NoError(t, err)
			require.Equal(t, tc.newTitle || tc.newBody, updated)
			if !updated {
				require.Nil(t, edited)
				return
			}

			// Only the fields that changed are sent
			require.NotNil(t, edited)
			if tc.newTitle {
				require.Equal(t, tc.expectTitle, edited.GetTitle())
			} else {
				require.Nil(t, edited.Title)
			}
			if tc.newBody {
				require.Equal(t, expected, edited.GetBody())
			} else {
				require.Nil(t, edited.Body)
			}
		})
	}
}

func TestRefreshTriageErrors(t *testing.T) {
	t.Parallel()
	th := &TriageHandler{}
	vuln := &api.Vulnerability{ID: testVulnID}

	_, err := th.RefreshTriage(&api.Triage{}, vuln)
	require.Error(t, err)

	_, err = th.RefreshTriage(&api.Triage{BackendID: "7"}, vuln)
	require.Error(t, err)
}
