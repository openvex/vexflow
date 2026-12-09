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

	testOtherRepository = "github.com/example/other"
	testTriageOrg       = "example"
	testTriageRepo      = ".vexflow"
)

func TestTriageLabels(t *testing.T) {
	t.Parallel()
	branch := &api.Branch{Repository: testRepository, Name: testBranchName}
	for _, tc := range []struct {
		name   string
		prefix string
		many   bool
		branch *api.Branch
		expect []string
	}{
		{"default", DefaultRepoLabelPrefix, true, branch, []string{testRepoLabel}},
		{"custom-prefix", "repository/", true, branch, []string{"repository/project"}},
		{"single-repo", DefaultRepoLabelPrefix, false, branch, []string{}},
		{"disabled", "", true, branch, []string{}},
		{"no-branch", DefaultRepoLabelPrefix, true, nil, []string{}},
		{"no-repository", DefaultRepoLabelPrefix, true, &api.Branch{Name: testBranchName}, []string{}},
		{
			"too-long", DefaultRepoLabelPrefix, true,
			&api.Branch{Repository: "github.com/example/" + strings.Repeat("a", maxLabelLength)},
			[]string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			th := &TriageHandler{options: Options{RepoLabelPrefix: tc.prefix}}
			require.Equal(t, tc.expect, th.triageLabels(tc.branch, tc.many))
		})
	}
}

// newLabelTestHandler returns a handler talking to a fake API that records
// the labels sent when creating an issue or labeling issue #7. The handler
// knows of triages for the repositories in repos.
func newLabelTestHandler(t *testing.T, prefix string, repos ...string) (th *TriageHandler, sent *[]string) {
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

	// The labels are already defined in the triage repository
	th = &TriageHandler{
		options: Options{Org: testTriageOrg, Repo: testTriageRepo, RepoLabelPrefix: prefix},
		client:  client,
		repos:   map[string]struct{}{},
		labels:  map[string]struct{}{testRepoLabel: {}},
	}
	for _, repo := range repos {
		th.repos[repo] = struct{}{}
	}
	return th, sent
}

func TestLabelTriage(t *testing.T) {
	t.Parallel()
	many := []string{testRepository, testOtherRepository}
	branch := &api.Branch{Repository: testRepository, Name: testBranchName}
	for _, tc := range []struct {
		name     string
		prefix   string
		repos    []string
		existing []string
		expect   []string
	}{
		{"missing", DefaultRepoLabelPrefix, many, nil, []string{testRepoLabel}},
		{"missing-among-others", DefaultRepoLabelPrefix, many, []string{"bug", "repo:other"}, []string{testRepoLabel}},
		{"present", DefaultRepoLabelPrefix, many, []string{"bug", testRepoLabel}, nil},
		{"present-other-case", DefaultRepoLabelPrefix, many, []string{"Repo:Project"}, nil},
		{"disabled", "", many, nil, nil},
		{"single-repo", DefaultRepoLabelPrefix, []string{testRepository}, nil, nil},
		{"no-triages-yet", DefaultRepoLabelPrefix, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			th, sent := newLabelTestHandler(t, tc.prefix, tc.repos...)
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

	// The first triage of a repository names it when there are others
	th, sent := newLabelTestHandler(t, DefaultRepoLabelPrefix, testOtherRepository)
	triage, err := th.CreateTriage(branch, vuln)
	require.NoError(t, err)
	require.Equal(t, []string{testRepoLabel}, *sent)
	require.Equal(t, []string{testRepoLabel}, triage.Labels)
	require.Equal(t, "7", triage.BackendID)

	// But not when it is the only repository
	th, sent = newLabelTestHandler(t, DefaultRepoLabelPrefix, testRepository)
	triage, err = th.CreateTriage(branch, vuln)
	require.NoError(t, err)
	require.Empty(t, *sent)
	require.Empty(t, triage.Labels)
}

func TestTracksManyRepos(t *testing.T) {
	t.Parallel()
	branch := &api.Branch{Repository: testRepository, Name: testBranchName}
	body := func(repo string) string {
		b, err := (&TriageHandler{}).generateIssueBody(
			&api.Branch{Repository: repo, Name: testBranchName},
			&api.Vulnerability{ID: testVulnID, Component: &api.Package{}},
		)
		require.NoError(t, err)
		return b
	}

	for _, tc := range []struct {
		name   string
		bodies []string
		expect bool
	}{
		{"no-issues", nil, false},
		{"same-repo", []string{body(testRepository), body(testRepository)}, false},
		{"other-repo", []string{body(testRepository), body(testOtherRepository)}, true},
		{"only-other-repo", []string{body(testOtherRepository)}, true},
		{"not-triages", []string{"just an issue", body(testRepository)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				issues := make([]*gogithub.Issue, 0, len(tc.bodies))
				for i := range tc.bodies {
					issues = append(issues, &gogithub.Issue{
						Number: gogithub.Int(i + 1),
						Body:   &tc.bodies[i],
						User:   &gogithub.User{Login: gogithub.String(DefaultTriageAuthor)},
					})
				}
				if err := json.NewEncoder(w).Encode(issues); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
				}
			}))
			defer server.Close()

			client := gogithub.NewClient(server.Client())
			baseURL, err := url.Parse(server.URL + "/")
			require.NoError(t, err)
			client.BaseURL = baseURL
			th := &TriageHandler{options: Options{Org: testTriageOrg, Repo: testTriageRepo}, client: client}

			// The issues are only read the first time
			for range 2 {
				many, err := th.tracksManyRepos(branch)
				require.NoError(t, err)
				require.Equal(t, tc.expect, many)
			}
			require.Equal(t, 1, calls)
		})
	}
}
