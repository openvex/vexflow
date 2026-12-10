// SPDX-FileCopyrightText: Copyright 2026 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

// Package manifest reads the documents that tell which artifacts were built
// from a commit of a repository: SLSA provenance attestations for now.
package manifest

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	gointoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/envelope"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/sirupsen/logrus"
)

// ErrNotManifest is returned for the documents that cannot tell which
// artifacts were built from a commit.
var ErrNotManifest = errors.New("document is not an artifacts manifest")

// ErrUntrusted is returned when none of the manifests read is signed by one
// of the manifest signers.
var ErrUntrusted = errors.New("no manifest signed by a manifest signer")

// ArtifactsManifest is a document that answers one question: which artifacts
// can it tell were built from a commit of a repository?
//
// Provenance attestations, SBOMs and release data can all answer it. Each
// knows how to find the repository and the commit in its own data.
type ArtifactsManifest interface {
	// Artifacts returns the artifacts the document says were built from a
	// commit of a repository. The repository is named without a scheme, as
	// in github.com/org/repo, and the commit by its full hash.
	//
	// When the document is about other code, another repository or another
	// commit, it returns no artifacts and no error.
	Artifacts(repository, commit string) ([]*gointoto.ResourceDescriptor, error)
}

// FromEnvelope returns the artifacts manifest in an attestation. It returns
// ErrNotManifest when the attestation is of a kind that is not one.
//
// The signature of the attestation is not checked here: ReadFile does it
// when it is given the signers to trust.
func FromEnvelope(env attestation.Envelope) (ArtifactsManifest, error) {
	if env == nil || env.GetStatement() == nil {
		return nil, ErrNotManifest
	}
	return FromStatement(env.GetStatement())
}

// FromStatement returns the artifacts manifest in an attestation statement.
// It returns ErrNotManifest when the statement is of a kind that is not one.
func FromStatement(statement attestation.Statement) (ArtifactsManifest, error) {
	if statement == nil || statement.GetPredicate() == nil {
		return nil, ErrNotManifest
	}
	if sources, ok := provenanceSources(statement.GetPredicate().GetParsed()); ok {
		return &Provenance{
			sources:  sources,
			subjects: statement.GetSubjects(),
		}, nil
	}
	return nil, ErrNotManifest
}

// ReadFile reads the artifacts manifests in a file of attestations: a
// sigstore bundle, a DSSE envelope or a list of them in the JSON lines
// format. The attestations in the file that are not manifests are skipped.
//
// When signers are passed, the manifest signers, the signatures of the
// manifests are verified and only those signed by one of them are returned.
// The rest are dropped: not signed, with a signature that does not verify or
// signed by someone else. It is an error if the file has manifests and none
// of them is trusted. Without signers nothing is verified.
func ReadFile(path string, signers ...*sapi.Identity) ([]ArtifactsManifest, error) {
	var (
		envs []attestation.Envelope
		err  error
	)
	if strings.EqualFold(filepath.Ext(path), ".jsonl") {
		envs, err = envelope.NewJSONL().ParseFile(path)
	} else {
		envs, err = envelope.Parsers.ParseFiles([]string{path})
	}
	if err != nil {
		return nil, fmt.Errorf("reading attestations from %s: %w", path, err)
	}

	manifests, untrusted, err := fromEnvelopes(envs, signers)
	if err != nil {
		return nil, fmt.Errorf("reading manifest from %s: %w", path, err)
	}
	if untrusted > 0 {
		if len(manifests) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrUntrusted, path)
		}
		logrus.Warnf(
			"Ignored %d of %d manifests in %s: not signed by a manifest signer",
			untrusted, untrusted+len(manifests), path,
		)
	}
	return manifests, nil
}

// fromEnvelopes returns the manifests in a list of attestations and the
// number of those dropped for not being signed by one of the signers. With
// no signers, none is checked.
func fromEnvelopes(envs []attestation.Envelope, signers []*sapi.Identity) (manifests []ArtifactsManifest, untrusted int, err error) {
	manifests = []ArtifactsManifest{}
	for i, env := range envs {
		m, err := FromEnvelope(env)
		if err != nil {
			if errors.Is(err, ErrNotManifest) {
				continue
			}
			return nil, 0, err
		}
		if len(signers) > 0 {
			if reason := distrust(env, signers); reason != "" {
				logrus.Debugf("Ignoring manifest #%d: %s", i, reason)
				untrusted++
				continue
			}
		}
		manifests = append(manifests, m)
	}
	return manifests, untrusted, nil
}

// distrust verifies the signature of an attestation and returns why it is
// not to be trusted, or an empty string when one of the signers signed it.
func distrust(env attestation.Envelope, signers []*sapi.Identity) string {
	if err := env.Verify(); err != nil {
		return fmt.Sprintf("verifying its signature: %v", err)
	}
	verification := env.GetVerification()
	if verification == nil || !verification.GetVerified() {
		return "it has no valid signature"
	}
	for _, id := range signers {
		if id != nil && verification.MatchesIdentity(id) {
			return ""
		}
	}
	return "it is not signed by a manifest signer"
}

// Artifacts returns the artifacts a list of manifests say were built from a
// commit of a repository, each of them once, see Deduplicate.
func Artifacts(manifests []ArtifactsManifest, repository, commit string) ([]*gointoto.ResourceDescriptor, error) {
	all := []*gointoto.ResourceDescriptor{}
	for _, m := range manifests {
		if m == nil {
			continue
		}
		artifacts, err := m.Artifacts(repository, commit)
		if err != nil {
			return nil, err
		}
		all = append(all, artifacts...)
	}
	return Deduplicate(all), nil
}

// Deduplicate returns a list of artifacts with each of them once, keeping
// the first and the order of the list. Two artifacts are the same when they
// share a digest.
func Deduplicate(artifacts []*gointoto.ResourceDescriptor) []*gointoto.ResourceDescriptor {
	ret := make([]*gointoto.ResourceDescriptor, 0, len(artifacts))
	seen := map[string]struct{}{}
	for _, artifact := range artifacts {
		if artifact == nil {
			continue
		}
		keys := digestKeys(artifact.GetDigest())
		if slices.ContainsFunc(keys, func(k string) bool { _, ok := seen[k]; return ok }) {
			continue
		}
		for _, k := range keys {
			seen[k] = struct{}{}
		}
		ret = append(ret, artifact)
	}
	return ret
}

// digestKeys returns a string for each digest of a set, to compare them
func digestKeys(digests map[string]string) []string {
	keys := make([]string, 0, len(digests))
	for algo, value := range digests {
		keys = append(keys, strings.ToLower(algo+":"+value))
	}
	slices.Sort(keys)
	return keys
}

// normalizeRepository returns the locator of a repository in the form it is
// compared in: host and path, in lower case, without a scheme, the reference
// it may end with or the .git suffix.
//
//	git+https://github.com/Org/Repo.git@refs/tags/v1.0.0  ->  github.com/org/repo
func normalizeRepository(locator string) string {
	s := strings.TrimSpace(locator)
	s = strings.TrimPrefix(s, "git+")
	_, rest, hasScheme := strings.Cut(s, "://")
	if hasScheme {
		s = rest
	}
	// Drop the user: git@github.com/org/repo
	if user, rest, ok := strings.Cut(s, "@"); ok && !strings.Contains(user, "/") {
		s = rest
	}
	// Drop the reference or the commit the locator ends with
	s, _, _ = strings.Cut(s, "@")
	s, _, _ = strings.Cut(s, "#")
	// The scp-like form: github.com:org/repo
	if host, path, ok := strings.Cut(s, ":"); ok && !hasScheme && !strings.Contains(host, "/") {
		s = host + "/" + path
	}
	s = strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
	return strings.ToLower(s)
}

// descriptors turns the subjects of a statement into resource descriptors,
// leaving out those with no digest: they cannot be the subject of anything.
func descriptors(subjects []attestation.Subject) []*gointoto.ResourceDescriptor {
	ret := make([]*gointoto.ResourceDescriptor, 0, len(subjects))
	for _, subject := range subjects {
		if subject == nil || len(subject.GetDigest()) == 0 {
			continue
		}
		digest := make(map[string]string, len(subject.GetDigest()))
		for algo, value := range subject.GetDigest() {
			digest[algo] = value
		}
		ret = append(ret, &gointoto.ResourceDescriptor{
			Name:   subject.GetName(),
			Uri:    subject.GetUri(),
			Digest: digest,
		})
	}
	return ret
}
