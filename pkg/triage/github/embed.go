// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

const (
	bodySeparator       = "### VEXFLOW==DATA ###"
	bodySeparatorNotice = "### VEXFLOW==NOTICE ###"
)

type EmbeddedMessage struct {
	BranchID string `json:"branch_id"`
	api.Triage
}

// repoSlug returns the short name of the branch repository (org/repo), the
// form GitHub uses to refer to it.
func repoSlug(branch *api.Branch) string {
	return strings.TrimPrefix(branch.Repository, "github.com/")
}

// generateIssueTitle returns the title of a triage issue. When the triage
// repository tracks more than one repository (manyRepos), the title names the
// repository and branch to tell the triages apart.
func generateIssueTitle(branch *api.Branch, vuln *api.Vulnerability, manyRepos bool) string {
	if !manyRepos {
		return fmt.Sprintf("%s: VEX Exploitability Triage", vuln.ID)
	}
	return fmt.Sprintf("%s in %s@%s: VEX Exploitability Triage", vuln.ID, repoSlug(branch), branch.Name)
}

func (th *TriageHandler) generateIssueBody(branch *api.Branch, vuln *api.Vulnerability) (string, error) {
	if branch.Identifier() == "" {
		return "", errors.New("branch identifier is empty")
	}
	message := &EmbeddedMessage{
		BranchID: branch.Identifier(),
		Triage: api.Triage{
			Vulnerability: vuln,
			Status:        api.StatusWaitingForAsessment,
			Branch:        branch,
		},
	}

	data, err := json.Marshal(message)
	if err != nil {
		return "", fmt.Errorf("marshaling embedded message: %w", err)
	}

	embed := "<!--\n" + bodySeparator + "\n" + string(data) + "\n" + bodySeparator + "\n-->"

	summaryRow := ""
	if vuln.Summary != "" {
		summaryRow = fmt.Sprintf("<tr><td><b>Summary:</b></td><td>%s</td></tr>", vuln.Summary)
		if vuln.Details != "" {
			summaryRow += fmt.Sprintf("\n<tr><td colspan=\"2\">%s</td></tr>", vuln.Details)
		}
	}

	return fmt.Sprintf(`
# Exploitability triage for %s in %s

This issue tracks the exploitability triage process for `+"`"+`%s`+"`"+` in the
`+"`"+`%s`+"`"+` branch of [%s](https://%s). Based on the outcome of this issue,
VEX (vulnerability exploitability exchange) data will be published to describe
the impact on the project.

## Triage Instructions:

If you are an authorized maintainer, comment on this issue to signal the vexflow
client how to move forward.

First, determine if the vulnerability affects the project branch:

<table>
<tr><td><b>Vulnerability:</b></td><td>%s</td></tr>
%s
<tr><td><b>Repository:</b></td><td>%s</td></tr>
<tr><td><b>Branch:</b></td><td>%s</td></tr>
<tr><td><b>Component:</b></td><td>%s</td></tr>
</table>

To register your assessment, determine if it affects the project branch and add
a slash command in a comment to generate the appropriate VEX statement:

### 🏷️ Not Affected

If the vulnerability does not impact the software project branch, issue a not_affected
statement. Follow the slash command with one of the VEX justification labels. Any 
extra text will be treated as the VEX impact statement.

`+"`"+`/not_affected:component_not_present`+"`"+`
`+"`"+`/not_affected:vulnerable_code_not_present`+"`"+`
`+"`"+`/not_affected:vulnerable_code_not_in_execute_path`+"`"+`
`+"`"+`/not_affected:vulnerable_code_cannot_be_controlled_by_adversary`+"`"+`
`+"`"+`/not_affected:inline_mitigations_already_exist`+"`"+`

__Example Comment:__

> `+"`"+`/not_affected:inline_mitigations_already_exist`+"`"+`
>
> The released artifacts have been patched with a custom fix, the vulnerability
> is no longer present.

### 🏷️ Affected

To assess the project _is_ affected by a vulnerability, issue an  
`+"`"+`affected`+"`"+` statement. Any text after the slash command will be
treated as the action_statement to be published along the status:

`+"`"+`/affected`+"`"+`

__Example Comment:__

> `+"`"+`/affected`+"`"+`
>
> The product is affected by CVE-1234-5678, it is recommended to firewall port
> 9000 while a patch is issued a new version is released.


### 🏷️ Fixed

For completeness' sake, you can issue a `+"`"+`fixed`+"`"+` statement. For normal
development flows, this is not required as vulnerabilities will no longer show
up in the code when dependencies are updated.

`+"`"+`/fixed`+"`"+`

__Example Comment:__

> `+"`"+`/fixed`+"`"+`

### 🏷️ Under Investigation

If you need more time to determine the impact, issue an
`+"`"+`under_investigation`+"`"+` statement to let users know the vulnerability
is being looked into. This issue will stay open, waiting for one of the other
slash commands with the final assessment.

`+"`"+`/under_investigation`+"`"+`

__Example Comment:__

> `+"`"+`/under_investigation`+"`"+`

### Handling This Issue

Closing this issue will stop the triage process. Once closed, vexflow will not
start a new triage process for the same vulnerability for the same
branch+component.

> [!NOTE]
> This issue's body contains hidden machine readable data to keep track of the
> triage process. Don't modify this message.

%s

`,
		vuln.ID, repoSlug(branch),
		vuln.ID, branch.Name, repoSlug(branch), branch.Repository,
		// Table
		vuln.ID, summaryRow, branch.Repository, branch.Name, vuln.Component.Purl,
		embed,
	), nil
}

func generatePublishNoticeComment(t *api.Triage, notice *api.StatementNotice) (string, error) {
	// Marshal the notice to json
	data, err := json.Marshal(notice)
	if err != nil {
		return "", fmt.Errorf("marshaling publish notice: %w", err)
	}

	dataBlock := "<!--\n" + bodySeparatorNotice + "\n" + string(data) + "\n" + bodySeparatorNotice + "\n-->\n"

	author := ""
	if t.LastCommand() != nil {
		author = " @" + t.LastCommand().AuthorHandle
	}

	comment := fmt.Sprintf("Thanks for the assessment%s!\n\n", author)
	comment += fmt.Sprintf("A VEX statement has been published capturing your review of the impact of %s ", t.Vulnerability.ID)
	if cmd := t.LastCommand(); cmd != nil && cmd.KeepsTriageOpen() {
		comment += "on the project. As it is still under investigation, this issue will stay open.\n\n"
		comment += "When you know the impact of the vulnerability, issue a new slash command "
		comment += "with the final assessment to update the VEX status.\n"
	} else {
		comment += "on the project. This issue will now be closed and no further action is needed.\n\n"
		comment += "If the exploitability status changes, feel free to open this issue again and "
		comment += "issue a new slash command to update the VEX status.\n"
	}
	comment += dataBlock

	return comment, nil
}
