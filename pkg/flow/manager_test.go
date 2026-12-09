package flow

import (
	"testing"

	"github.com/stretchr/testify/require"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

func TestGetLocalRepoRemoteURL(t *testing.T) {
	t.Parallel()
	url, err := getLocalRepoRemoteURL("../../")
	require.NoError(t, err, url)
	require.NotEmpty(t, url)

	_, err = getLocalRepoRemoteURL("/cheetos")
	require.Error(t, err)
}

func TestGetLocalRepoBranch(t *testing.T) {
	t.Parallel()
	branch, err := getLocalRepoBranch("../../")
	require.NoError(t, err, branch)
	require.NotEmpty(t, branch)
}

// closeBackend is a triage backend that serves a fixed list of triages and
// records the ones it is asked to close.
type closeBackend struct {
	api.TriageBackend
	triages []*api.Triage
	closed  []string
}

func (cb *closeBackend) ListBranchTriages(*api.Branch) ([]*api.Triage, error) {
	return cb.triages, nil
}

func (cb *closeBackend) LabelTriage(*api.Triage) (bool, error) {
	return false, nil
}

func (cb *closeBackend) CloseTriage(t *api.Triage) error {
	cb.closed = append(cb.closed, t.BackendID)
	return nil
}

// TestUpdateBranchFlow checks that updating without a scan only closes the
// triages that are done, never those still waiting for an assessment.
func TestUpdateBranchFlow(t *testing.T) {
	t.Parallel()
	newTriage := func(nr string, status api.TriageStatus) *api.Triage {
		return &api.Triage{
			BackendID:     nr,
			Status:        status,
			Vulnerability: &api.Vulnerability{ID: "CVE-2025-000" + nr},
		}
	}
	backend := &closeBackend{
		triages: []*api.Triage{
			newTriage("1", api.StatusWaitingForAsessment),
			newTriage("2", api.StatusWaitingForClose),
			newTriage("3", api.StatusClosed),
			newTriage("4", api.StatusWaitingForAsessment),
		},
	}

	mgr, err := New(WithBackend(backend))
	require.NoError(t, err)

	require.NoError(t, mgr.UpdateBranchFlow(&api.Branch{
		Repository: "github.com/example/project", Name: "main",
	}))
	require.Equal(t, []string{"2"}, backend.closed)
}
