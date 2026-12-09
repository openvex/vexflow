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

	for _, tc := range []struct {
		name       string
		stored     string
		mutate     func(*api.Vulnerability)
		mustUpdate bool
	}{
		{"unchanged", current, func(*api.Vulnerability) {}, false},
		{"unchanged-crlf", strings.ReplaceAll(current, "\n", "\r\n"), func(*api.Vulnerability) {}, false},
		{"unchanged-trimmed", strings.TrimSpace(current), func(*api.Vulnerability) {}, false},
		{"visible-data-changed", current, func(v *api.Vulnerability) { v.Summary = "A better summary" }, true},
		{"hidden-data-changed", current, func(v *api.Vulnerability) { v.Aliases = append(v.Aliases, "GO-2025-0001") }, true},
		{"body-tampered", "nothing to see here", func(*api.Vulnerability) {}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var edited *string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/repos/example/.vexflow/issues/7" {
					http.NotFound(w, r)
					return
				}
				body := tc.stored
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
					edited = req.Body
					body = req.GetBody()
				}
				if err := json.NewEncoder(w).Encode(&gogithub.Issue{
					Number: gogithub.Int(7), Body: &body,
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
			require.Equal(t, tc.mustUpdate, updated)
			if !tc.mustUpdate {
				require.Nil(t, edited)
				return
			}
			require.NotNil(t, edited)
			require.Equal(t, expected, *edited)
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
