// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v60/github"
	"github.com/stretchr/testify/require"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

const (
	testOutsider     = "mallory"
	testCustomAuthor = "vexflow-bot"
	testMalformed    = "{not json"
)

// newTestIssueBody returns the body of a triage issue of the test branch
func newTestIssueBody(t *testing.T, repo string) string {
	t.Helper()
	body, err := (&TriageHandler{}).generateIssueBody(
		&api.Branch{Repository: repo, Name: testBranchName},
		&api.Vulnerability{ID: testVulnID, Component: &api.Package{}},
	)
	require.NoError(t, err)
	return body
}

// TestReadTriageIssue checks which issues of the triage repository are taken
// as triages: only the ones vexflow opened, with consistent data.
func TestReadTriageIssue(t *testing.T) {
	t.Parallel()
	valid := newTestIssueBody(t, testRepository)

	// A triage listed under a branch that publishes for another one
	mismatch := strings.Replace(
		valid, `"branch_id":"`+testRepository+`@`, `"branch_id":"`+testOtherRepository+`@`, 1,
	)
	require.NotEqual(t, valid, mismatch)

	noBranch := strings.Join([]string{
		"", `{"branch_id":"` + testRepository + `@` + testBranchName + `","vulnerability":{"id":"` + testVulnID + `"}}`, "",
	}, bodySeparator)
	malformed := strings.Join([]string{"", testMalformed, ""}, bodySeparator)
	noVuln := strings.Replace(valid, `"vulnerability":{"id":"`+testVulnID+`"`, `"vulnerability":{"id":""`, 1)
	require.NotEqual(t, valid, noVuln)

	for _, tc := range []struct {
		name     string
		author   string
		login    string
		body     string
		isPull   bool
		expect   bool
		mustFail bool
	}{
		{"vexflow", "", DefaultTriageAuthor, valid, false, true, false},
		{"login-case", "", "GitHub-Actions[bot]", valid, false, true, false},
		{"outsider", "", testOutsider, valid, false, false, false},
		{"maintainer", "", testApprover, valid, false, false, false},
		{"no-author", "", "", valid, false, false, false},
		{"pull-request", "", DefaultTriageAuthor, valid, true, false, false},
		{"not-a-triage", "", DefaultTriageAuthor, "just an issue", false, false, false},
		{"branch-mismatch", "", DefaultTriageAuthor, mismatch, false, false, false},
		{"no-branch", "", DefaultTriageAuthor, noBranch, false, false, false},
		{"malformed", "", DefaultTriageAuthor, malformed, false, false, true},
		{"no-vulnerability", "", DefaultTriageAuthor, noVuln, false, false, true},
		{"outsider-malformed", "", testOutsider, malformed, false, false, false},
		{"custom-author", testCustomAuthor, testCustomAuthor, valid, false, true, false},
		{"custom-author-default-bot", testCustomAuthor, DefaultTriageAuthor, valid, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			issue := &gogithub.Issue{Number: gogithub.Int(7), Body: &tc.body}
			if tc.login != "" {
				issue.User = &gogithub.User{Login: &tc.login}
			}
			if tc.isPull {
				issue.PullRequestLinks = &gogithub.PullRequestLinks{}
			}

			th := &TriageHandler{options: Options{TriageAuthor: tc.author}}
			embedded, err := th.readTriageIssue(issue)
			if tc.mustFail {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if !tc.expect {
				require.Nil(t, embedded)
				return
			}
			require.NotNil(t, embedded)
			require.Equal(t, testRepository+"@"+testBranchName, embedded.BranchID)
		})
	}
}

// TestListBranchTriagesAuthors checks that issues planted in the triage
// repository are not listed as triages and that issues that cannot be read,
// whoever wrote them, don't break the run.
func TestListBranchTriagesAuthors(t *testing.T) {
	t.Parallel()
	valid := newTestIssueBody(t, testRepository)
	other := newTestIssueBody(t, testOtherRepository)
	malformed := strings.Join([]string{"", testMalformed, ""}, bodySeparator)

	issue := func(nr int, login, body string) *gogithub.Issue {
		return &gogithub.Issue{
			Number: gogithub.Int(nr),
			State:  gogithub.String("open"),
			Body:   &body,
			User:   &gogithub.User{Login: &login},
		}
	}
	pull := issue(5, DefaultTriageAuthor, valid)
	pull.PullRequestLinks = &gogithub.PullRequestLinks{}

	issues := []*gogithub.Issue{
		issue(1, DefaultTriageAuthor, valid),
		issue(2, testOutsider, valid),
		issue(3, testOutsider, other),
		issue(4, testOutsider, malformed),
		pull,
		issue(6, DefaultTriageAuthor, malformed),
		issue(7, DefaultTriageAuthor, "just an issue"),
		issue(8, DefaultTriageAuthor, valid),
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any = []*gogithub.IssueComment{}
		if r.URL.Path == "/repos/example/.vexflow/issues" {
			data = issues
		}
		if err := json.NewEncoder(w).Encode(data); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	client := gogithub.NewClient(server.Client())
	baseURL, err := url.Parse(server.URL + "/")
	require.NoError(t, err)
	client.BaseURL = baseURL

	th := &TriageHandler{
		options: Options{Org: testTriageOrg, Repo: testTriageRepo},
		client:  client,
		Owners:  &Owners{Approvers: []string{testApprover}},
	}

	branch := &api.Branch{Repository: testRepository, Name: testBranchName}
	triages, err := th.ListBranchTriages(branch)
	require.NoError(t, err)
	require.Len(t, triages, 2)
	require.Equal(t, "1", triages[0].BackendID)
	require.Equal(t, "8", triages[1].BackendID)

	// The planted issue of another repository does not count either
	many, err := th.tracksManyRepos(branch)
	require.NoError(t, err)
	require.False(t, many)
}

// TestReadTriageStatusForgedNotices checks that a publish notice only counts
// when vexflow wrote it, whoever else posts one, and that a notice that
// cannot be read is skipped.
func TestReadTriageStatusForgedNotices(t *testing.T) {
	t.Parallel()
	notice, err := generatePublishNoticeComment(
		&api.Triage{
			Vulnerability: &api.Vulnerability{ID: testVulnID},
			SlashCommands: []*api.SlashCommand{{Command: api.CommandAffected, AuthorHandle: testApprover}},
		},
		&api.StatementNotice{StatementID: "abc"},
	)
	require.NoError(t, err)
	malformed := strings.Join([]string{"", testMalformed, ""}, bodySeparatorNotice)

	type comment struct{ login, body string }
	for _, tc := range []struct {
		name     string
		comments []comment
		expect   api.TriageStatus
	}{
		{
			"vexflow",
			[]comment{{testApprover, api.CommandAffected}, {DefaultTriageAuthor, notice}},
			api.StatusWaitingForClose,
		},
		{
			"outsider",
			[]comment{{testApprover, api.CommandAffected}, {testOutsider, notice}},
			api.StatusWaitingForStatement,
		},
		{
			"maintainer",
			[]comment{{testApprover, api.CommandAffected}, {testApprover, notice}},
			api.StatusWaitingForStatement,
		},
		{
			"outsider-before-assessment",
			[]comment{{testOutsider, notice}},
			api.StatusWaitingForAsessment,
		},
		{
			"vexflow-malformed",
			[]comment{{testApprover, api.CommandAffected}, {DefaultTriageAuthor, malformed}},
			api.StatusWaitingForStatement,
		},
		{
			"vexflow-malformed-then-published",
			[]comment{
				{testApprover, api.CommandAffected}, {DefaultTriageAuthor, malformed}, {DefaultTriageAuthor, notice},
			},
			api.StatusWaitingForClose,
		},
		{
			"outsider-malformed",
			[]comment{{testApprover, api.CommandAffected}, {testOutsider, malformed}},
			api.StatusWaitingForStatement,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			comments := make([]*gogithub.IssueComment, 0, len(tc.comments))
			for i := range tc.comments {
				comments = append(comments, &gogithub.IssueComment{
					ID:        gogithub.Int64(int64(i + 1)),
					Body:      &tc.comments[i].body,
					User:      &gogithub.User{Login: &tc.comments[i].login},
					CreatedAt: &gogithub.Timestamp{Time: time.Unix(int64(1700000000+i), 0)},
				})
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if err := json.NewEncoder(w).Encode(comments); err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
				}
			}))
			defer server.Close()

			client := gogithub.NewClient(server.Client())
			baseURL, err := url.Parse(server.URL + "/")
			require.NoError(t, err)
			client.BaseURL = baseURL

			th := &TriageHandler{
				options: Options{Org: testTriageOrg, Repo: testTriageRepo},
				client:  client,
				Owners:  &Owners{Approvers: []string{testApprover}},
			}

			triage := &api.Triage{BackendID: "7"}
			require.NoError(t, th.ReadTriageStatus(triage))
			require.Equal(t, tc.expect, triage.Status)
		})
	}
}
