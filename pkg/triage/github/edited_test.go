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

// TestReadTriageStatusEditedCommands checks that a slash command in a comment
// that was edited is not acted upon, unless its statement is already out.
func TestReadTriageStatusEditedCommands(t *testing.T) {
	t.Parallel()
	notice := func(cmd string) string {
		body, err := generatePublishNoticeComment(
			&api.Triage{
				Vulnerability: &api.Vulnerability{ID: testVulnID},
				SlashCommands: []*api.SlashCommand{{Command: cmd, AuthorHandle: testApprover}},
			},
			&api.StatementNotice{StatementID: "statement-1"},
		)
		require.NoError(t, err)
		return body
	}

	type comment struct {
		body   string
		edited bool
	}
	for _, tc := range []struct {
		name      string
		comments  []comment
		expect    api.TriageStatus
		commands  []string
		reactions int
		replies   int
	}{
		{"not-edited", []comment{{api.CommandAffected, false}}, api.StatusWaitingForStatement, []string{api.CommandAffected}, 0, 0},
		{"edited", []comment{{api.CommandAffected, true}}, api.StatusWaitingForAsessment, nil, 1, 1},
		{
			"edited-not-last",
			[]comment{{api.CommandAffected, true}, {"thanks!", false}},
			api.StatusWaitingForAsessment, nil, 1, 0,
		},
		{
			"edited-then-published",
			[]comment{{api.CommandAffected, true}, {notice(api.CommandAffected), false}},
			api.StatusWaitingForClose,
			[]string{api.CommandAffected},
			0, 0,
		},
		{
			"edited-investigation-published",
			[]comment{{api.CommandUnderInvestigation, true}, {notice(api.CommandUnderInvestigation), false}},
			api.StatusWaitingForAsessment,
			[]string{api.CommandUnderInvestigation},
			0, 0,
		},
		{
			"edited-then-posted-again",
			[]comment{{api.CommandAffected, true}, {api.CommandFixed, false}},
			api.StatusWaitingForStatement,
			[]string{api.CommandFixed},
			0, 0,
		},
		{
			"edited-after-pending-command",
			[]comment{{api.CommandFixed, false}, {api.CommandAffected, true}},
			api.StatusWaitingForStatement,
			[]string{api.CommandFixed},
			1, 1,
		},
		{
			// The notice is for the command that was waiting, not the edited one
			"notice-of-earlier-command",
			[]comment{{api.CommandFixed, false}, {api.CommandAffected, true}, {notice(api.CommandFixed), false}},
			api.StatusWaitingForClose,
			[]string{api.CommandFixed},
			1, 0,
		},
		{
			"published-then-edited-command",
			[]comment{
				{api.CommandUnderInvestigation, false},
				{notice(api.CommandUnderInvestigation), false},
				{api.CommandAffected, true},
			},
			api.StatusWaitingForAsessment,
			[]string{api.CommandUnderInvestigation},
			1, 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			comments := make([]*gogithub.IssueComment, 0, len(tc.comments))
			for i := range tc.comments {
				// Maintainers write the commands, vexflow the notices
				author := testApprover
				if strings.Contains(tc.comments[i].body, bodySeparatorNotice) {
					author = DefaultTriageAuthor
				}
				created := time.Unix(int64(1700000000+i), 0)
				updated := created
				if tc.comments[i].edited {
					updated = created.Add(time.Hour)
				}
				comments = append(comments, &gogithub.IssueComment{
					ID:        gogithub.Int64(int64(i + 1)),
					Body:      &tc.comments[i].body,
					User:      &gogithub.User{Login: gogithub.String(author)},
					CreatedAt: &gogithub.Timestamp{Time: created},
					UpdatedAt: &gogithub.Timestamp{Time: updated},
				})
			}

			reactions, replies := 0, []string{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var reply any = comments
				switch {
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/reactions"):
					reactions++
					reply = map[string]string{"content": "confused"}
				case r.Method == http.MethodPost:
					posted := &gogithub.IssueComment{}
					if err := json.NewDecoder(r.Body).Decode(posted); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					replies = append(replies, posted.GetBody())
					reply = posted
				}
				if err := json.NewEncoder(w).Encode(reply); err != nil {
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

			commands := make([]string, 0, len(triage.SlashCommands))
			for _, cmd := range triage.SlashCommands {
				commands = append(commands, cmd.Command)
			}
			require.ElementsMatch(t, tc.commands, commands)
			require.Equal(t, tc.reactions, reactions)
			require.Len(t, replies, tc.replies)
			for _, r := range replies {
				require.Contains(t, r, "was edited after it was posted")
			}
		})
	}
}
