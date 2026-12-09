// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	gogithub "github.com/google/go-github/v60/github"
	"github.com/stretchr/testify/require"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

const (
	testRepository = "github.com/example/project"
	testRepoLabel  = "repo:project"
	testBranchName = "main"
)

func TestTriageLabels(t *testing.T) {
	t.Parallel()
	branch := &api.Branch{Repository: testRepository, Name: testBranchName}
	for _, tc := range []struct {
		name   string
		prefix string
		branch *api.Branch
		expect []string
	}{
		{"default", DefaultRepoLabelPrefix, branch, []string{testRepoLabel}},
		{"custom-prefix", "repository/", branch, []string{"repository/project"}},
		{"disabled", "", branch, []string{}},
		{"no-branch", DefaultRepoLabelPrefix, nil, []string{}},
		{"no-repository", DefaultRepoLabelPrefix, &api.Branch{Name: testBranchName}, []string{}},
		{
			"too-long", DefaultRepoLabelPrefix,
			&api.Branch{Repository: "github.com/example/" + strings.Repeat("a", maxLabelLength)},
			[]string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			th := &TriageHandler{options: Options{RepoLabelPrefix: tc.prefix}}
			require.Equal(t, tc.expect, th.triageLabels(tc.branch))
		})
	}
}

// newLabelTestHandler returns a handler talking to a fake API that records
// the labels sent when creating an issue or labeling issue #7.
func newLabelTestHandler(t *testing.T, prefix string) (th *TriageHandler, sent *[]string) {
	t.Helper()
	sent = &[]string{}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls > 1 {
			http.Error(w, "unexpected second call", http.StatusInternalServerError)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/example/.vexflow/issues/7/labels":
			if err := json.NewDecoder(r.Body).Decode(sent); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte("[]")) //nolint:errcheck
		case r.Method == http.MethodPost && r.URL.Path == "/repos/example/.vexflow/issues":
			req := &gogithub.IssueRequest{}
			if err := json.NewDecoder(r.Body).Decode(req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			*sent = req.GetLabels()
			_, _ = w.Write([]byte(`{"number": 7}`)) //nolint:errcheck
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	client := gogithub.NewClient(server.Client())
	baseURL, err := url.Parse(server.URL + "/")
	require.NoError(t, err)
	client.BaseURL = baseURL

	return &TriageHandler{
		options: Options{Org: "example", Repo: ".vexflow", RepoLabelPrefix: prefix},
		client:  client,
	}, sent
}

func TestLabelTriage(t *testing.T) {
	t.Parallel()
	branch := &api.Branch{Repository: testRepository, Name: testBranchName}
	for _, tc := range []struct {
		name     string
		prefix   string
		existing []string
		expect   []string
	}{
		{"missing", DefaultRepoLabelPrefix, nil, []string{testRepoLabel}},
		{"missing-among-others", DefaultRepoLabelPrefix, []string{"bug", "repo:other"}, []string{testRepoLabel}},
		{"present", DefaultRepoLabelPrefix, []string{"bug", testRepoLabel}, nil},
		{"present-other-case", DefaultRepoLabelPrefix, []string{"Repo:Project"}, nil},
		{"disabled", "", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			th, sent := newLabelTestHandler(t, tc.prefix)
			triage := &api.Triage{BackendID: "7", Branch: branch, Labels: tc.existing}

			labeled, err := th.LabelTriage(triage)
			require.NoError(t, err)
			require.Equal(t, tc.expect != nil, labeled)
			if tc.expect == nil {
				require.Empty(t, *sent)
				require.Equal(t, tc.existing, triage.Labels)
				return
			}
			require.Equal(t, tc.expect, *sent)
			require.Subset(t, triage.Labels, tc.expect)

			// Now that the triage has them, there is nothing else to add
			labeled, err = th.LabelTriage(triage)
			require.NoError(t, err)
			require.False(t, labeled)
		})
	}
}

func TestCreateTriageLabels(t *testing.T) {
	t.Parallel()
	branch := &api.Branch{Repository: testRepository, Name: testBranchName}
	vuln := &api.Vulnerability{
		ID:        testVulnID,
		Component: &api.Package{Purl: "pkg:golang/example.com/lib@v1.0.0"},
	}

	th, sent := newLabelTestHandler(t, DefaultRepoLabelPrefix)
	triage, err := th.CreateTriage(branch, vuln)
	require.NoError(t, err)
	require.Equal(t, []string{testRepoLabel}, *sent)
	require.Equal(t, []string{testRepoLabel}, triage.Labels)
	require.Equal(t, "7", triage.BackendID)
}
