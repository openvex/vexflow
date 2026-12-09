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

	gogithub "github.com/google/go-github/v60/github"
	"github.com/stretchr/testify/require"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

const (
	testSeverityHigh = "severity/high"
	testSeverityLow  = "severity/low"
	testLabelsPath   = "/repos/example/.vexflow/labels"
	testIssuePath    = testIssuesPath + "/7/labels"
	testIssuesPath   = "/repos/example/.vexflow/issues"

	testSeverityCritical = "severity/critical"
	testOtherLabel       = "bug"
	testPurl             = "pkg:golang/example.com/lib@v1.0.0"
)

// labelCalls records what a handler asked the fake API to do with labels
type labelCalls struct {
	lists   int
	created map[string]string // name: color
	added   []string
	removed []string
	issue   []string // labels of a new issue
}

// newSeverityTestHandler returns a handler talking to a fake API of a triage
// repository that has the labels in defined, and the record of its calls.
// When conflict is set, creating a label fails as if it already existed.
func newSeverityTestHandler(t *testing.T, opts *Options, conflict bool, defined ...string) (*TriageHandler, *labelCalls) {
	t.Helper()
	calls := &labelCalls{created: map[string]string{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reply any = []string{}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == testLabelsPath:
			calls.lists++
			labels := make([]*gogithub.Label, 0, len(defined))
			for i := range defined {
				labels = append(labels, &gogithub.Label{Name: &defined[i]})
			}
			reply = labels
		case r.Method == http.MethodPost && r.URL.Path == testLabelsPath:
			label := &gogithub.Label{}
			if err := json.NewDecoder(r.Body).Decode(label); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			calls.created[label.GetName()] = label.GetColor()
			reply = label
			if conflict {
				w.WriteHeader(http.StatusUnprocessableEntity)
				reply = map[string]any{
					"message": "Validation Failed",
					"errors":  []map[string]string{{"resource": "Label", "code": "already_exists", "field": "name"}},
				}
			}
		case r.Method == http.MethodPost && r.URL.Path == testIssuePath:
			if err := json.NewDecoder(r.Body).Decode(&calls.added); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, testIssuePath+"/"):
			calls.removed = append(calls.removed, strings.TrimPrefix(r.URL.Path, testIssuePath+"/"))
		case r.Method == http.MethodPost && r.URL.Path == testIssuesPath:
			req := &gogithub.IssueRequest{}
			if err := json.NewDecoder(r.Body).Decode(req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			calls.issue = req.GetLabels()
			reply = map[string]int{"number": 7}
		default:
			http.NotFound(w, r)
			return
		}
		if err := json.NewEncoder(w).Encode(reply); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))
	t.Cleanup(server.Close)

	client := gogithub.NewClient(server.Client())
	baseURL, err := url.Parse(server.URL + "/")
	require.NoError(t, err)
	client.BaseURL = baseURL

	options := *opts
	options.Org = testTriageOrg
	options.Repo = testTriageRepo
	return &TriageHandler{options: options, client: client, repos: map[string]struct{}{}}, calls
}

func TestSeverityLabel(t *testing.T) {
	t.Parallel()
	th := &TriageHandler{options: Options{SeverityLabelPrefix: DefaultSeverityLabelPrefix}}
	require.Equal(t, testSeverityCritical, th.severityLabel(api.SeverityCritical))
	require.Equal(t, testSeverityHigh, th.severityLabel(api.SeverityHigh))
	require.Equal(t, "severity/medium", th.severityLabel(api.SeverityMedium))
	require.Equal(t, testSeverityLow, th.severityLabel(api.SeverityLow))
	require.Empty(t, th.severityLabel(""))
	require.Empty(t, th.severityLabel("terrible"))

	// From red to green, and grey for the rest
	require.Equal(t, "b60205", th.labelColor(testSeverityCritical))
	require.Equal(t, "d93f0b", th.labelColor(testSeverityHigh))
	require.Equal(t, "fbca04", th.labelColor("severity/medium"))
	require.Equal(t, "0e8a16", th.labelColor(testSeverityLow))
	require.Equal(t, defaultLabelColor, th.labelColor(testRepoLabel))
	require.Equal(t, "ededed", defaultLabelColor)

	require.Empty(t, (&TriageHandler{}).severityLabel(api.SeverityHigh))
	long := &TriageHandler{options: Options{SeverityLabelPrefix: strings.Repeat("s", maxLabelLength)}}
	require.Empty(t, long.severityLabel(api.SeverityHigh))
}

func TestLabelTriageSeverity(t *testing.T) {
	t.Parallel()
	defaults := Options{RepoLabelPrefix: DefaultRepoLabelPrefix, SeverityLabelPrefix: DefaultSeverityLabelPrefix}
	many := []string{testRepository, testOtherRepository}
	single := []string{testRepository}

	for _, tc := range []struct {
		name     string
		opts     Options
		repos    []string
		conflict bool
		defined  []string
		existing []string
		severity api.Severity
		created  map[string]string
		added    []string
		removed  []string
		expect   []string
	}{
		{
			"new-label", defaults, single, false,
			[]string{testOtherLabel},
			nil, api.SeverityHigh,
			map[string]string{testSeverityHigh: "d93f0b"},
			[]string{testSeverityHigh},
			nil,
			[]string{testSeverityHigh},
		},
		{
			"with-repository", defaults, many, false, nil, nil, api.SeverityCritical,
			map[string]string{testRepoLabel: "ededed", testSeverityCritical: "b60205"},
			[]string{testRepoLabel, testSeverityCritical},
			nil,
			[]string{testRepoLabel, testSeverityCritical},
		},
		{
			"labels-defined", defaults, many, false,
			[]string{testRepoLabel, "Severity/High"},
			nil, api.SeverityHigh,
			map[string]string{},
			[]string{testRepoLabel, testSeverityHigh},
			nil,
			[]string{testRepoLabel, testSeverityHigh},
		},
		{
			"created-meanwhile", defaults, single, true, nil, nil, api.SeverityLow,
			map[string]string{testSeverityLow: "0e8a16"},
			[]string{testSeverityLow},
			nil,
			[]string{testSeverityLow},
		},
		{
			"severity-changed", defaults, single, false,
			[]string{testSeverityLow, testSeverityHigh},
			[]string{testOtherLabel, testSeverityLow},
			api.SeverityHigh,
			map[string]string{},
			[]string{testSeverityHigh},
			[]string{testSeverityLow},
			[]string{testOtherLabel, testSeverityHigh},
		},
		{
			"two-severities", defaults, single, false,
			[]string{testSeverityLow, testSeverityHigh},
			[]string{testSeverityLow, testSeverityHigh},
			api.SeverityHigh,
			map[string]string{},
			nil,
			[]string{testSeverityLow},
			[]string{testSeverityHigh},
		},
		{
			"up-to-date", defaults, single, false, nil,
			[]string{testSeverityHigh},
			api.SeverityHigh,
			map[string]string{},
			nil, nil,
			[]string{testSeverityHigh},
		},
		{
			"unknown-keeps-label", defaults, single, false, nil,
			[]string{testSeverityLow},
			"",
			map[string]string{},
			nil, nil,
			[]string{testSeverityLow},
		},
		{
			"turned-off",
			Options{RepoLabelPrefix: DefaultRepoLabelPrefix},
			single, false, nil,
			[]string{testSeverityLow},
			api.SeverityHigh,
			map[string]string{},
			nil, nil,
			[]string{testSeverityLow},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			th, calls := newSeverityTestHandler(t, &tc.opts, tc.conflict, tc.defined...)
			for _, repo := range tc.repos {
				th.repos[repo] = struct{}{}
			}
			triage := &api.Triage{
				BackendID:     "7",
				Branch:        &api.Branch{Repository: testRepository, Name: testBranchName},
				Vulnerability: &api.Vulnerability{ID: testVulnID, Severity: tc.severity},
				Labels:        tc.existing,
			}

			changed, err := th.LabelTriage(triage)
			require.NoError(t, err)
			require.Equal(t, tc.added != nil || tc.removed != nil, changed)
			require.Equal(t, tc.created, calls.created)
			require.Equal(t, tc.added, calls.added)
			require.Equal(t, tc.removed, calls.removed)
			require.ElementsMatch(t, tc.expect, triage.Labels)

			// The second time there is nothing to do, and the labels of the
			// repository are not read again
			lists := calls.lists
			changed, err = th.LabelTriage(triage)
			require.NoError(t, err)
			require.False(t, changed)
			require.Equal(t, lists, calls.lists)
			require.LessOrEqual(t, lists, 1)
		})
	}
}

func TestCreateTriageSeverity(t *testing.T) {
	t.Parallel()
	th, calls := newSeverityTestHandler(t, &Options{
		RepoLabelPrefix: DefaultRepoLabelPrefix, SeverityLabelPrefix: DefaultSeverityLabelPrefix,
	}, false)
	th.repos[testOtherRepository] = struct{}{}

	triage, err := th.CreateTriage(
		&api.Branch{Repository: testRepository, Name: testBranchName},
		&api.Vulnerability{
			ID:        testVulnID,
			Severity:  api.SeverityMedium,
			Component: &api.Package{Purl: testPurl},
		},
	)
	require.NoError(t, err)

	// The labels are created with their colors before the issue uses them
	labels := []string{testRepoLabel, "severity/medium"}
	require.Equal(t, map[string]string{testRepoLabel: "ededed", "severity/medium": "fbca04"}, calls.created)
	require.Equal(t, labels, calls.issue)
	require.Equal(t, labels, triage.Labels)
}
