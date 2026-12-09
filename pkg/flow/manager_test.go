package flow

import (
	"testing"

	"github.com/policylabs/attestation"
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

// noticePublisher is a publisher that takes any attestation.
type noticePublisher struct {
	api.VexPublisher
}

func (np *noticePublisher) PublishAttestation(attestation.Statement) (*api.StatementNotice, error) {
	return &api.StatementNotice{StatementID: "abc"}, nil
}

func (cb *closeBackend) AppendPublishNotice(t *api.Triage, notice *api.StatementNotice) error {
	t.LastCommand().Notice = notice
	return nil
}

// TestPublishStatements checks that triages are closed after publishing
// their statements, except those left under investigation.
func TestPublishStatements(t *testing.T) {
	t.Parallel()
	newTriage := func(nr, command string) *api.Triage {
		return &api.Triage{
			BackendID: nr,
			Status:    api.StatusWaitingForStatement,
			Branch:    &api.Branch{Repository: "github.com/example/project", Name: "main"},
			Vulnerability: &api.Vulnerability{
				ID:        "CVE-2025-000" + nr,
				Component: &api.Package{Purl: "pkg:golang/example.com/lib@v1.0.0"},
			},
			SlashCommands: []*api.SlashCommand{{Command: command}},
		}
	}
	triages := []*api.Triage{
		newTriage("1", api.CommandAffected),
		newTriage("2", api.CommandUnderInvestigation),
		newTriage("3", api.CommandNotAffected+":"+api.JustificationComponentNotPresent),
		newTriage("4", api.CommandFixed),
	}

	backend := &closeBackend{}
	mgr, err := New(WithBackend(backend), WithPublisher(&noticePublisher{}))
	require.NoError(t, err)

	require.NoError(t, mgr.PublishStatements(triages))
	require.Equal(t, []string{"1", "3", "4"}, backend.closed)

	// All get their notice, the one under investigation waits again
	for _, tr := range triages {
		require.NotNil(t, tr.LastCommand().Notice)
	}
	require.Equal(t, api.StatusWaitingForAsessment, triages[1].Status)
}
