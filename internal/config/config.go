// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
	"sigs.k8s.io/release-utils/helpers"
)

// Load reads and parses the vexflow configuration file
func Load(path string) (*Data, error) {
	if !helpers.Exists(path) {
		return nil, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	ret := &Data{}
	if err := yaml.Unmarshal(data, ret); err != nil {
		return nil, fmt.Errorf("unmarshaling config file: %w", err)
	}
	return ret, nil
}

type Data struct {
	Repositories []string `yaml:"repositories"`

	// RepoLabelPrefix is the prefix of the label that marks the repository a
	// triage issue is for (default "repo:"). Set to an empty string to not
	// label the issues.
	RepoLabelPrefix *string `yaml:"repo_label_prefix"`
}
