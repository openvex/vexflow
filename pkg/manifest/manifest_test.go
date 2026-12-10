// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package manifest

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/statement/intoto"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"
)

const (
	// The provenance of the vexflow v0.0.6 release, as published with it
	vexflowProvenance = "testdata/vexflow-v0.0.6.intoto.jsonl"
	vexflowRepo       = "github.com/openvex/vexflow"
	vexflowCommit     = "d224fe770158df9baf85107225cdad12dc9256b4"

	testRepo   = "github.com/example/project"
	testCommit = "abababababababababababababababababababab"
	sha256Algo = "sha256"
)

func names(artifacts []*gointoto.ResourceDescriptor) []string {
	ret := make([]string, 0, len(artifacts))
	for _, a := range artifacts {
		ret = append(ret, a.GetName())
	}
	return ret
}

// statement returns the manifest in an in-toto statement in JSON
func statement(t *testing.T, data string) (ArtifactsManifest, error) {
	t.Helper()
	s, err := (&intoto.Parser{}).Parse([]byte(data))
	require.NoError(t, err)
	return FromStatement(s)
}

const subjects = `"subject":[
  {"name":"project-linux-amd64","digest":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}},
  {"name":"project-darwin-arm64","digest":{"sha256":"2222222222222222222222222222222222222222222222222222222222222222"}},
  {"name":"no-digest"}
]`

func TestVexflowProvenance(t *testing.T) {
	t.Parallel()
	manifests, err := ReadFile(vexflowProvenance)
	require.NoError(t, err)
	require.Len(t, manifests, 1)
	require.IsType(t, &Provenance{}, manifests[0])

	released := []string{
		"openvex-vexflow-golang-dist-proxy-vexflow.spdx3.json",
		"openvex-vexflow.spdx3.json",
		"vexflow-v0.0.6-darwin-arm64",
		"vexflow-v0.0.6-linux-amd64",
		"vexflow-v0.0.6-linux-arm64",
		"vexflow-v0.0.6-windows-amd64.exe",
	}

	for _, tc := range []struct {
		name       string
		repository string
		commit     string
		expected   []string
	}{
		{"the commit of the release", vexflowRepo, vexflowCommit, released},
		{"repository as a url", "https://github.com/openvex/vexflow", vexflowCommit, released},
		{"repository as a locator", "git+https://github.com/openvex/vexflow.git@refs/heads/main", vexflowCommit, released},
		{"case of the repository and the commit", "GitHub.com/OpenVEX/vexflow", strings.ToUpper(vexflowCommit), released},
		{"another commit", vexflowRepo, testCommit, []string{}},
		{"a prefix of the commit", vexflowRepo, vexflowCommit[:12], []string{}},
		{"another repository", "github.com/openvex/go-vex", vexflowCommit, []string{}},
		{"a fork", "github.com/mallory/vexflow", vexflowCommit, []string{}},
		{"a repository with the same prefix", "github.com/openvex/vexflow-fork", vexflowCommit, []string{}},
		{"no commit", vexflowRepo, "", []string{}},
		{"no repository", "", vexflowCommit, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			artifacts, err := manifests[0].Artifacts(tc.repository, tc.commit)
			require.NoError(t, err)
			require.Equal(t, tc.expected, names(artifacts))
			for _, a := range artifacts {
				require.Len(t, a.GetDigest()[sha256Algo], 64)
			}
		})
	}
}

func TestProvenanceVersions(t *testing.T) {
	t.Parallel()
	built := []string{"project-linux-amd64", "project-darwin-arm64"}

	for _, tc := range []struct {
		name      string
		statement string
	}{
		{"v1", `{"_type":"https://in-toto.io/Statement/v1",` + subjects + `,"predicateType":"https://slsa.dev/provenance/v1","predicate":{
			"buildDefinition":{"buildType":"https://example.com/build","resolvedDependencies":[
				{"uri":"git+https://github.com/example/other@refs/heads/main","digest":{"gitCommit":"` + testCommit + `"}},
				{"uri":"git+https://github.com/example/project@refs/heads/main","digest":{"gitCommit":"` + testCommit + `"}}
			]},"runDetails":{"builder":{"id":"https://example.com/builder"}}}}`},
		{"v1 with a sha1 digest", `{"_type":"https://in-toto.io/Statement/v1",` + subjects + `,"predicateType":"https://slsa.dev/provenance/v1","predicate":{
			"buildDefinition":{"buildType":"https://example.com/build","resolvedDependencies":[
				{"uri":"https://github.com/example/project.git","digest":{"sha1":"` + testCommit + `"}}
			]},"runDetails":{"builder":{"id":"https://example.com/builder"}}}}`},
		{"v0.2 materials", `{"_type":"https://in-toto.io/Statement/v0.1",` + subjects + `,"predicateType":"https://slsa.dev/provenance/v0.2","predicate":{
			"builder":{"id":"https://example.com/builder"},"buildType":"https://example.com/build",
			"materials":[{"uri":"git+https://github.com/example/project@refs/tags/v1.0.0","digest":{"sha1":"` + testCommit + `"}}]}}`},
		{"v0.2 config source", `{"_type":"https://in-toto.io/Statement/v0.1",` + subjects + `,"predicateType":"https://slsa.dev/provenance/v0.2","predicate":{
			"builder":{"id":"https://example.com/builder"},"buildType":"https://example.com/build",
			"invocation":{"configSource":{"uri":"git+https://github.com/example/project@refs/tags/v1.0.0","digest":{"sha1":"` + testCommit + `"},"entryPoint":"build.yaml"}}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m, err := statement(t, tc.statement)
			require.NoError(t, err)

			// The subjects with a digest were built from the commit
			artifacts, err := m.Artifacts(testRepo, testCommit)
			require.NoError(t, err)
			require.Equal(t, built, names(artifacts))

			// And from no other
			artifacts, err = m.Artifacts(testRepo, strings.Repeat("cd", 20))
			require.NoError(t, err)
			require.Empty(t, artifacts)
		})
	}

	// The commit of another repository in the build does not count
	m, err := statement(t, `{"_type":"https://in-toto.io/Statement/v1",`+subjects+`,"predicateType":"https://slsa.dev/provenance/v1","predicate":{
		"buildDefinition":{"buildType":"https://example.com/build","resolvedDependencies":[
			{"uri":"git+https://github.com/example/other","digest":{"gitCommit":"`+testCommit+`"}},
			{"uri":"git+https://github.com/example/project","digest":{"gitCommit":"`+strings.Repeat("cd", 20)+`"}}
		]},"runDetails":{"builder":{"id":"https://example.com/builder"}}}}`)
	require.NoError(t, err)
	artifacts, err := m.Artifacts(testRepo, testCommit)
	require.NoError(t, err)
	require.Empty(t, artifacts)
}

func TestNotManifest(t *testing.T) {
	t.Parallel()
	_, err := statement(t, `{"_type":"https://in-toto.io/Statement/v1",`+subjects+`,"predicateType":"https://openvex.dev/ns/v0.2.0","predicate":{
		"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.com/vex","author":"a","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[]}}`)
	require.ErrorIs(t, err, ErrNotManifest)

	_, err = FromStatement(nil)
	require.ErrorIs(t, err, ErrNotManifest)
	_, err = FromEnvelope(nil)
	require.ErrorIs(t, err, ErrNotManifest)

	_, err = ReadFile(filepath.Join(t.TempDir(), "missing.jsonl"))
	require.Error(t, err)

	// A file with no manifests has none, it is not an error
	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	manifests, err := ReadFile(empty)
	require.NoError(t, err)
	require.Empty(t, manifests)
}

// fakeManifest returns canned artifacts
type fakeManifest struct {
	artifacts []*gointoto.ResourceDescriptor
	err       error
}

func (fm *fakeManifest) Artifacts(string, string) ([]*gointoto.ResourceDescriptor, error) {
	return fm.artifacts, fm.err
}

func TestArtifacts(t *testing.T) {
	t.Parallel()
	artifact := func(name string, digests map[string]string) *gointoto.ResourceDescriptor {
		return &gointoto.ResourceDescriptor{Name: name, Digest: digests}
	}
	one := artifact("one", map[string]string{sha256Algo: "11"})
	two := artifact("two", map[string]string{sha256Algo: "22", "sha512": "2222"})

	artifacts, err := Artifacts([]ArtifactsManifest{
		&fakeManifest{artifacts: []*gointoto.ResourceDescriptor{one, two}},
		nil,
		&fakeManifest{},
		&fakeManifest{artifacts: []*gointoto.ResourceDescriptor{
			artifact("one-again", map[string]string{sha256Algo: "11"}),
			artifact("two-by-another-digest", map[string]string{"sha512": "2222"}),
			artifact("three", map[string]string{sha256Algo: "33"}),
		}},
	}, testRepo, testCommit)
	require.NoError(t, err)
	require.Equal(t, []string{"one", "two", "three"}, names(artifacts))

	artifacts, err = Artifacts(nil, testRepo, testCommit)
	require.NoError(t, err)
	require.Empty(t, artifacts)

	// Deduplicate keeps the first of each artifact, in order
	require.Equal(t, []string{"two", "one"}, names(Deduplicate([]*gointoto.ResourceDescriptor{
		two, nil, one, artifact("two-again", map[string]string{sha256Algo: "22"}), one,
	})))
	require.Empty(t, Deduplicate(nil))

	synthErr := errors.New("synthetic error")
	_, err = Artifacts([]ArtifactsManifest{&fakeManifest{err: synthErr}}, testRepo, testCommit)
	require.ErrorIs(t, err, synthErr)
}

func TestNormalizeRepository(t *testing.T) {
	t.Parallel()
	for input, expected := range map[string]string{
		"github.com/example/project":                              testRepo,
		"https://github.com/example/project":                      testRepo,
		"https://github.com/Example/Project.git":                  testRepo,
		"https://github.com/example/project/":                     testRepo,
		"git+https://github.com/example/project":                  testRepo,
		"git+https://github.com/example/project@refs/tags/v1.0.0": testRepo,
		"git+https://github.com/example/project@" + testCommit:    testRepo,
		"git+https://github.com/example/project.git#main":         testRepo,
		"git+ssh://git@github.com/example/project.git":            testRepo,
		"git@github.com:example/project.git":                      testRepo,
		"https://token@github.com/example/project":                testRepo,
		"ssh://git@git.example.com:2222/example/project.git":      "git.example.com:2222/example/project",
		"https://github.com/example/project-other":                "github.com/example/project-other",
		"": "",
	} {
		require.Equal(t, expected, normalizeRepository(input), input)
	}
}

// signedEnvelope is an attestation that verifies to a canned result
type signedEnvelope struct {
	attestation.Envelope
	statement    attestation.Statement
	verification *sapi.Verification
	err          error
	verified     bool
}

func (se *signedEnvelope) GetStatement() attestation.Statement {
	return se.statement
}

func (se *signedEnvelope) Verify(...any) error {
	se.verified = true
	return se.err
}

func (se *signedEnvelope) GetVerification() attestation.Verification {
	// The result is only there after verifying
	if !se.verified || se.verification == nil {
		return nil
	}
	return se.verification
}

func TestManifestSigners(t *testing.T) {
	t.Parallel()
	const (
		actionsIssuer = "https://token.actions.githubusercontent.com"
		sigAttested   = "attested"
		attestor      = "https://github.com/slsa-framework/actions/.github/workflows/attest_actions.yml@refs/tags/v1.0.0"
	)
	provenance := func(name string) attestation.Statement {
		s, err := (&intoto.Parser{}).Parse([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[
			{"name":"` + name + `","digest":{"sha256":"1111111111111111111111111111111111111111111111111111111111111111"}}
		],"predicateType":"https://slsa.dev/provenance/v1","predicate":{
			"buildDefinition":{"buildType":"https://example.com/build","resolvedDependencies":[
				{"uri":"git+https://github.com/example/project","digest":{"gitCommit":"` + testCommit + `"}}
			]},"runDetails":{"builder":{"id":"https://example.com/builder"}}}}`))
		require.NoError(t, err)
		return s
	}
	signedBy := func(name, issuer, identity, source string) *signedEnvelope {
		return &signedEnvelope{statement: provenance(name), verification: &sapi.Verification{
			Signature: &sapi.SignatureVerification{
				Verified: true,
				Identities: []*sapi.Identity{{Sigstore: &sapi.IdentitySigstore{
					Issuer: issuer, Identity: identity, SourceRepositoryUri: source,
				}}},
			},
		}}
	}
	newEnvelopes := func() []attestation.Envelope {
		badSignature := signedBy("bad-signature", actionsIssuer, attestor, "https://"+testRepo)
		badSignature.verification.Signature.Verified = false
		verifyError := signedBy("verify-error", actionsIssuer, attestor, "https://"+testRepo)
		verifyError.err = errors.New("no trust root")

		vex, err := (&intoto.Parser{}).Parse([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[
			{"name":"not-a-manifest","digest":{"sha256":"3333333333333333333333333333333333333333333333333333333333333333"}}
		],"predicateType":"https://example.com/other","predicate":{}}`))
		require.NoError(t, err)

		return []attestation.Envelope{
			signedBy(sigAttested, actionsIssuer, attestor, "https://"+testRepo),
			signedBy("other-repository", actionsIssuer, attestor, "https://github.com/mallory/project"),
			signedBy("other-workflow", actionsIssuer, "https://github.com/mallory/actions/.github/workflows/attest.yml@refs/heads/main", "https://"+testRepo),
			signedBy("person", "https://accounts.google.com", "someone@example.com", ""),
			badSignature,
			verifyError,
			&signedEnvelope{statement: provenance("unsigned")},
			// Not a manifest: never verified, never counted
			&signedEnvelope{statement: vex, err: errors.New("must not be verified")},
		}
	}
	artifactsOf := func(manifests []ArtifactsManifest) []string {
		ret := make([]string, 0, len(manifests))
		for _, m := range manifests {
			artifacts, err := m.Artifacts(testRepo, testCommit)
			require.NoError(t, err)
			ret = append(ret, names(artifacts)...)
		}
		return ret
	}
	attestorOf := func(source string) *sapi.Identity {
		return &sapi.Identity{Sigstore: &sapi.IdentitySigstore{
			IssuerMatch: &sapi.StringMatcher{Kind: &sapi.StringMatcher_Exact{Exact: actionsIssuer}},
			IdentityMatch: &sapi.StringMatcher{Kind: &sapi.StringMatcher_Regex{
				Regex: `^https://github\.com/slsa-framework/actions/\.github/workflows/attest_actions\.yml@.+$`,
			}},
			SourceRepositoryUriMatch: &sapi.StringMatcher{Kind: &sapi.StringMatcher_Exact{Exact: source}},
		}}
	}
	person, err := sapi.NewIdentityFromSpec("sigstore::https://accounts.google.com::someone@example.com")
	require.NoError(t, err)

	for _, tc := range []struct {
		name      string
		signers   []*sapi.Identity
		expected  []string
		untrusted int
	}{
		{
			name:     "no signers, nothing is verified",
			expected: []string{sigAttested, "other-repository", "other-workflow", "person", "bad-signature", "verify-error", "unsigned"},
		},
		{
			name:      "the attestor run for the repository",
			signers:   []*sapi.Identity{attestorOf("https://" + testRepo)},
			expected:  []string{sigAttested},
			untrusted: 6,
		},
		{
			name:      "any of the signers is enough",
			signers:   []*sapi.Identity{person, nil, attestorOf("https://" + testRepo)},
			expected:  []string{sigAttested, "person"},
			untrusted: 5,
		},
		{
			name:      "signers of none of them",
			signers:   []*sapi.Identity{attestorOf("https://github.com/example/other")},
			expected:  []string{},
			untrusted: 7,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			envs := newEnvelopes()
			manifests, untrusted, err := fromEnvelopes(envs, tc.signers)
			require.NoError(t, err)
			require.Equal(t, tc.expected, artifactsOf(manifests))
			require.Equal(t, tc.untrusted, untrusted)

			// Only the manifests are verified, and only with signers
			for i, env := range envs {
				se, ok := env.(*signedEnvelope)
				require.True(t, ok)
				require.Equal(t, len(tc.signers) > 0 && i < len(envs)-1, se.verified, i)
			}
		})
	}

	// The provenance of vexflow is a real signed bundle. Nothing here can
	// tell who signed it without the sigstore trust root, so with a signer
	// that is not its own it is not trusted, whether it verifies or not.
	_, err = ReadFile(vexflowProvenance, person)
	require.ErrorIs(t, err, ErrUntrusted)
}
