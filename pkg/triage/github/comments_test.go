// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"encoding/json"
	"fmt"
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

const testApprover = "alice"

// TestReadTriageStatusAllComments checks that the triage status takes into
// account the comments beyond the first page the API returns.
func TestReadTriageStatusAllComments(t *testing.T) {
	t.Parallel()
	const (
		pageSize = 100
		total    = 205
	)

	// A long conversation where the assessment is the very last comment
	comments := make([]*gogithub.IssueComment, 0, total)
	for i := range total {
		body := fmt.Sprintf("comment %d", i)
		if i == total-1 {
			body = "/affected\n\nUpdate to the next release"
		}
		comments = append(comments, &gogithub.IssueComment{
			ID:        gogithub.Int64(int64(i + 1)),
			Body:      &body,
			User:      &gogithub.User{Login: gogithub.String(testApprover)},
			CreatedAt: &gogithub.Timestamp{Time: time.Unix(int64(1700000000+i), 0)},
		})
	}

	pages := []int{}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/example/.vexflow/issues/7/comments" {
			http.NotFound(w, r)
			return
		}
		page := 1
		if p := r.URL.Query().Get("page"); p != "" {
			if _, err := fmt.Sscanf(p, "%d", &page); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		pages = append(pages, page)

		start := (page - 1) * pageSize
		end := min(start+pageSize, total)
		if end < total {
			w.Header().Set("Link", fmt.Sprintf(
				`<%s%s?page=%d>; rel="next"`, server.URL, r.URL.Path, page+1,
			))
		}
		if err := json.NewEncoder(w).Encode(comments[start:end]); err != nil {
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

	all, err := th.listComments(t.Context(), 7)
	require.NoError(t, err)
	require.Len(t, all, total)
	require.Equal(t, []int{1, 2, 3}, pages)

	triage := &api.Triage{BackendID: "7"}
	require.NoError(t, th.ReadTriageStatus(triage))
	require.Equal(t, api.StatusWaitingForStatement, triage.Status)
	require.NotNil(t, triage.LastCommand())
	require.Equal(t, api.CommandAffected, triage.LastCommand().Command)
}

// TestReadTriageStatusNotices checks the status of a triage after a statement
// is published: it is done, unless the statement was under_investigation.
func TestReadTriageStatusNotices(t *testing.T) {
	t.Parallel()

	command := func(cmd string) *api.Triage {
		return &api.Triage{
			Vulnerability: &api.Vulnerability{ID: testVulnID},
			SlashCommands: []*api.SlashCommand{{Command: cmd, AuthorHandle: testApprover}},
		}
	}
	notice := func(cmd string) string {
		body, err := generatePublishNoticeComment(command(cmd), &api.StatementNotice{StatementID: "abc"})
		require.NoError(t, err)
		return body
	}

	// The notice tells the maintainer what happens to the issue
	require.Contains(t, notice(api.CommandUnderInvestigation), "this issue will stay open")
	require.Contains(t, notice(api.CommandAffected), "This issue will now be closed")

	for _, tc := range []struct {
		name     string
		comments []string
		expect   api.TriageStatus
	}{
		{"no-comments", nil, api.StatusWaitingForAsessment},
		{"assessed", []string{api.CommandAffected}, api.StatusWaitingForStatement},
		{"published", []string{api.CommandAffected, notice(api.CommandAffected)}, api.StatusWaitingForClose},
		{"investigating", []string{api.CommandUnderInvestigation}, api.StatusWaitingForStatement},
		{
			"investigating-published",
			[]string{api.CommandUnderInvestigation, notice(api.CommandUnderInvestigation)},
			api.StatusWaitingForAsessment,
		},
		{
			"investigating-then-assessed",
			[]string{api.CommandUnderInvestigation, notice(api.CommandUnderInvestigation), api.CommandFixed},
			api.StatusWaitingForStatement,
		},
		{
			"investigating-then-published",
			[]string{
				api.CommandUnderInvestigation, notice(api.CommandUnderInvestigation),
				api.CommandFixed, notice(api.CommandFixed),
			},
			api.StatusWaitingForClose,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			comments := make([]*gogithub.IssueComment, 0, len(tc.comments))
			for i := range tc.comments {
				// Maintainers write the commands, vexflow the notices
				author := testApprover
				if strings.Contains(tc.comments[i], bodySeparatorNotice) {
					author = DefaultTriageAuthor
				}
				comments = append(comments, &gogithub.IssueComment{
					ID:        gogithub.Int64(int64(i + 1)),
					Body:      &tc.comments[i],
					User:      &gogithub.User{Login: gogithub.String(author)},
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
