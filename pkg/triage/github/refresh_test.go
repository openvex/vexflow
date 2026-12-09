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

	branch := &api.Branch{Repository: "github.com/example/project", Name: "main"}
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

	currentTitle := generateIssueTitle(branch, newVuln())
	require.Equal(t, testVulnID+" in example/project@main: VEX Exploitability Triage", currentTitle)
	require.Contains(t, current, "branch of [example/project](https://github.com/example/project)")

	noChange := func(*api.Vulnerability) {}
	for _, tc := range []struct {
		name        string
		storedTitle string
		stored      string
		mutate      func(*api.Vulnerability)
		newTitle    bool
		newBody     bool
	}{
		{"unchanged", currentTitle, current, noChange, false, false},
		{"unchanged-crlf", currentTitle, strings.ReplaceAll(current, "\n", "\r\n"), noChange, false, false},
		{"unchanged-trimmed", currentTitle, strings.TrimSpace(current), noChange, false, false},
		{"visible-data-changed", currentTitle, current, func(v *api.Vulnerability) { v.Summary = "A better summary" }, false, true},
		{"hidden-data-changed", currentTitle, current, func(v *api.Vulnerability) { v.Aliases = append(v.Aliases, "GO-2025-0001") }, false, true},
		{"body-tampered", currentTitle, "nothing to see here", noChange, false, true},
		{"old-title", testVulnID + ": VEX Exploitability Triage", current, noChange, true, false},
		{"old-title-and-body", "something else", "nothing to see here", noChange, true, true},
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
				options: Options{Org: "example", Repo: ".vexflow"},
				client:  client,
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
				require.Equal(t, currentTitle, edited.GetTitle())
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
