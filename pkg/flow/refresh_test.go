// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

// refreshBackend is a triage backend that records the triages it was asked
// to refresh.
type refreshBackend struct {
	api.TriageBackend
	changed   map[string]bool
	refreshed map[string]*api.Vulnerability
	err       error
}

func (rb *refreshBackend) RefreshTriage(t *api.Triage, vuln *api.Vulnerability) (bool, error) {
	if rb.err != nil {
		return false, rb.err
	}
	rb.refreshed[t.BackendID] = vuln
	return rb.changed[t.BackendID], nil
}

// labelBackend is a triage backend that labels the triages that have none.
type labelBackend struct {
	api.TriageBackend
	err error
}

func (lb *labelBackend) LabelTriage(t *api.Triage) (bool, error) {
	if lb.err != nil {
		return false, lb.err
	}
	if len(t.Labels) > 0 {
		return false, nil
	}
	t.Labels = []string{"repo:project"}
	return true, nil
}

func TestLabelTriages(t *testing.T) {
	t.Parallel()
	newTriage := func(status api.TriageStatus, labels ...string) *api.Triage {
		return &api.Triage{
			Vulnerability: &api.Vulnerability{ID: "CVE-2025-0001"},
			Status:        status,
			Labels:        labels,
		}
	}
	triages := []*api.Triage{
		newTriage(api.StatusWaitingForAsessment),
		newTriage(api.StatusWaitingForAsessment, "repo:project"),
		newTriage(api.StatusClosed),
	}

	// Closed triages get their labels too
	labeled, err := (&defaultImplementation{}).LabelTriages(&labelBackend{}, triages)
	require.NoError(t, err)
	require.Equal(t, 2, labeled)
	for _, tr := range triages {
		require.Equal(t, []string{"repo:project"}, tr.Labels)
	}

	_, err = (&defaultImplementation{}).LabelTriages(&labelBackend{err: errors.New("backend down")}, triages)
	require.Error(t, err)
}

func TestRefreshTriages(t *testing.T) {
	t.Parallel()

	newVuln := func(id, summary string) *api.Vulnerability {
		return &api.Vulnerability{
			ID:        id,
			Summary:   summary,
			Component: &api.Package{Purl: "pkg:golang/example.com/lib@v1.0.0"},
		}
	}
	newTriage := func(nr, id string, status api.TriageStatus) *api.Triage {
		return &api.Triage{BackendID: nr, Vulnerability: newVuln(id, ""), Status: status}
	}

	scanned := []*api.Vulnerability{
		newVuln("CVE-2025-0001", "fresh one"),
		newVuln("CVE-2025-0002", "fresh two"),
		newVuln("CVE-2025-0003", "fresh three"),
		newVuln("CVE-2025-0004", "fresh four"),
	}
	triages := []*api.Triage{
		newTriage("1", "CVE-2025-0001", api.StatusWaitingForAsessment),
		newTriage("2", "CVE-2025-0002", api.StatusWaitingForStatement),
		newTriage("3", "CVE-2025-0003", api.StatusWaitingForClose),
		newTriage("4", "CVE-2025-0004", api.StatusClosed),
		newTriage("5", "CVE-2025-0005", api.StatusWaitingForAsessment),
	}

	scanned[1].Severity = api.SeverityHigh
	scanned[3].Severity = api.SeverityLow

	backend := &refreshBackend{
		changed:   map[string]bool{"1": true, "3": true},
		refreshed: map[string]*api.Vulnerability{},
	}

	updated, err := (&defaultImplementation{}).RefreshTriages(backend, scanned, triages)
	require.NoError(t, err)
	require.Equal(t, 2, updated)

	// Closed triages and those no longer in the scan are not touched
	require.Len(t, backend.refreshed, 3)
	require.NotContains(t, backend.refreshed, "4")
	require.NotContains(t, backend.refreshed, "5")

	// The backend gets the vulnerability from the scan, not the triage's
	require.Equal(t, "fresh one", backend.refreshed["1"].Summary)

	// The triages take the severity the scan found, the ones that are not
	// refreshed don't
	require.Empty(t, triages[0].Vulnerability.Severity)
	require.Equal(t, api.SeverityHigh, triages[1].Vulnerability.Severity)
	require.Empty(t, triages[3].Vulnerability.Severity)

	backend.err = errors.New("backend down")
	_, err = (&defaultImplementation{}).RefreshTriages(backend, scanned, triages)
	require.Error(t, err)
}
