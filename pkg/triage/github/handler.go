// SPDX-FileCopyrightText: Copyright 2025 The OpenVEX Authors
// SPDX-License-Identifier: Apache-2.0

package github

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	gogithub "github.com/google/go-github/v60/github"
	"github.com/sirupsen/logrus"
	"golang.org/x/oauth2"

	api "github.com/openvex/vexflow/pkg/api/v1"
)

var ErrRepositoryNotFound = errors.New("the specified triage repository does not exist")

func ParseSlug(slug string) (org, repo string, err error) {
	parts := strings.Split(slug, "/")
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid repo slug %q", slug)
	}
	return parts[0], parts[1], nil
}

func New(funcs ...fnOption) (*TriageHandler, error) {
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		return nil, fmt.Errorf("GITHUB_TOKEN not set")
	}

	httpClient := oauth2.NewClient(context.Background(), oauth2.StaticTokenSource(
		&oauth2.Token{AccessToken: token},
	))

	client := gogithub.NewClient(httpClient)
	th := &TriageHandler{
		options: Options{
			RepoLabelPrefix:     DefaultRepoLabelPrefix,
			SeverityLabelPrefix: DefaultSeverityLabelPrefix,
			TriageAuthor:        DefaultTriageAuthor,
		},
		client: client,
	}

	for _, fn := range funcs {
		if err := fn(th); err != nil {
			return nil, err
		}
	}

	return th, nil
}

type TriageHandler struct {
	options Options
	Owners  *Owners
	client  *gogithub.Client

	// repos are the repositories that have triages in the triage repository.
	// It is nil until the issues are read.
	repos map[string]struct{}

	// labels are the names (in lowercase) of the labels defined in the
	// triage repository. It is nil until they are read.
	labels map[string]struct{}
}

// embeddedRepo returns the repository a triage read from an issue is for.
func embeddedRepo(embedded *EmbeddedMessage) string {
	if embedded.Branch != nil && embedded.Branch.Repository != "" {
		return embedded.Branch.Repository
	}
	if i := strings.LastIndex(embedded.BranchID, "@"); i >= 0 {
		return embedded.BranchID[:i]
	}
	return embedded.BranchID
}

// writtenByVexflow returns true when the user is the account vexflow runs as
// in the triage repository.
func (th *TriageHandler) writtenByVexflow(user *gogithub.User) bool {
	author := th.options.TriageAuthor
	if author == "" {
		author = DefaultTriageAuthor
	}
	return strings.EqualFold(user.GetLogin(), author)
}

// readTriageIssue returns the triage data of an issue, or nil when the issue
// is not a triage. Anyone can open issues and pull requests in the triage
// repository, so the only triages are the issues vexflow wrote itself.
func (th *TriageHandler) readTriageIssue(issue *gogithub.Issue) (*EmbeddedMessage, error) {
	if issue.IsPullRequest() {
		return nil, nil
	}

	if !th.writtenByVexflow(issue.GetUser()) {
		if strings.Contains(issue.GetBody(), bodySeparator) {
			logrus.Warnf(
				"Ignoring issue #%d: it has triage data but was opened by %q",
				issue.GetNumber(), issue.GetUser().GetLogin(),
			)
		}
		return nil, nil
	}

	embedded, err := extractEmbeddedMessage(issue)
	if err != nil || embedded == nil {
		return nil, err
	}

	// The triage is looked up by its branch identifier, but the statements
	// are written for the branch in the data. They have to be the same.
	if embedded.Branch == nil || embedded.Branch.Identifier() != embedded.BranchID {
		logrus.Warnf(
			"Ignoring issue #%d: its branch does not match its branch identifier (%q)",
			issue.GetNumber(), embedded.BranchID,
		)
		return nil, nil
	}

	if embedded.Vulnerability == nil || embedded.Vulnerability.ID == "" {
		return nil, fmt.Errorf("triage data has no vulnerability (issue #%d)", issue.GetNumber())
	}

	return embedded, nil
}

// tracksManyRepos returns true when the triage repository holds triages for
// more repositories than the one of the branch. Only then the issues need to
// tell which repository they are for in their title and labels.
func (th *TriageHandler) tracksManyRepos(branch *api.Branch) (bool, error) {
	if th.repos == nil {
		issues, err := th.listIssues(context.Background())
		if err != nil {
			return false, fmt.Errorf(
				"fetching issues from %s/%s: %w", th.options.Org, th.options.Repo, err,
			)
		}
		repos := map[string]struct{}{}
		for _, i := range issues {
			// Issues we cannot parse don't count
			if embedded, err := th.readTriageIssue(i); err == nil && embedded != nil {
				repos[embeddedRepo(embedded)] = struct{}{}
			}
		}
		th.repos = repos
	}

	for repo := range th.repos {
		if repo != "" && repo != branch.Repository {
			return true, nil
		}
	}
	return false, nil
}

// ReadStatusList
func (th *TriageHandler) ReadStatusList([]*api.Vulnerability) {
}

// EnsureOwnersData reads the OWNERS data if its not set.
func (th *TriageHandler) EnsureOwnersData() error {
	if th.Owners == nil {
		logrus.Debugf("No OWNERS defined, loading")
		// Parse the owners file
		if err := th.ReadOwners(); err != nil {
			return fmt.Errorf("parsing owners file: %w", err)
		}
		logrus.Debugf("OWNERS loaded: %+v", th.Owners)
	}
	return nil
}

// ListTriages returns a list of all triages in a repo for a branch
func (th *TriageHandler) ListBranchTriages(branch *api.Branch) ([]*api.Triage, error) {
	if err := th.EnsureOwnersData(); err != nil {
		return nil, err
	}
	if branch.Identifier() == "" {
		return nil, fmt.Errorf("branch identifier is invalid")
	}

	issues, err := th.listIssues(context.Background())
	if err != nil {
		return nil, fmt.Errorf(
			"fetching issues from %s/%s: %w", th.options.Org, th.options.Repo, err,
		)
	}

	ret := []*api.Triage{}
	repos := map[string]struct{}{}
	logrus.Debugf("backend returned %d issues", len(issues))

	for _, i := range issues {
		// An issue we cannot read must not stop the triage of all the others
		embedded, err := th.readTriageIssue(i)
		if err != nil {
			logrus.Warnf("Ignoring issue #%d: %v", i.GetNumber(), err)
			continue
		}

		if embedded == nil {
			continue
		}

		repos[embeddedRepo(embedded)] = struct{}{}

		if i.GetState() == "closed" {
			embedded.Status = api.StatusClosed
		}

		// Assign the issue number to the triage object
		embedded.BackendID = fmt.Sprintf("%d", i.GetNumber())

		embedded.Labels = make([]string, 0, len(i.Labels))
		for _, l := range i.Labels {
			embedded.Labels = append(embedded.Labels, l.GetName())
		}

		if embedded.Status != api.StatusClosed {
			if err := th.ReadTriageStatus(&embedded.Triage); err != nil {
				return nil, err
			}
		}

		if embedded.BranchID == branch.Identifier() {
			ret = append(ret, &embedded.Triage)
		}
	}
	th.repos = repos
	return ret, nil
}

// extractEmbeddedMessage reads the data embedded by vexflow into the issue body
func extractEmbeddedMessage(issue *gogithub.Issue) (*EmbeddedMessage, error) {
	body := issue.GetBody()
	if !strings.Contains(body, bodySeparator) {
		return nil, nil
	}

	parts := strings.Split(body, bodySeparator)
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed issue body (issue #%d)", issue.GetNumber())
	}

	embedded := &EmbeddedMessage{}
	if err := json.Unmarshal([]byte(parts[1]), embedded); err != nil {
		return nil, fmt.Errorf("parsing triage data from issue: %w", err)
	}

	return embedded, nil
}

// listIssues returns all the open issues
func (th *TriageHandler) listIssues(ctx context.Context) ([]*gogithub.Issue, error) {
	issues := []*gogithub.Issue{}
	page := 0
	for {
		opts := &gogithub.IssueListByRepoOptions{
			State: "all", // o open o closed
			// Creator:   "", ?? tal vez?
			// Labels: []string{},
			// Sort:      "", // created, updated, and comments
			// Direction: "", // asc, desc.
			// Since: time.Time{},
			ListOptions: gogithub.ListOptions{
				Page:    page,
				PerPage: 100,
			},
		}
		moreIssues, response, err := th.client.Issues.ListByRepo(ctx, th.options.Org, th.options.Repo, opts)
		if err != nil {
			if strings.Contains(err.Error(), "404 Not Found") {
				return nil, ErrRepositoryNotFound
			}
			return nil, fmt.Errorf("fetching issues from repo: %w", err)
		}

		issues = append(issues, moreIssues...)

		if page = response.NextPage; page == 0 {
			break
		}
	}
	return issues, nil
}

// listComments returns all the comments of an issue, oldest first.
func (th *TriageHandler) listComments(ctx context.Context, nr int) ([]*gogithub.IssueComment, error) {
	comments := []*gogithub.IssueComment{}
	opts := &gogithub.IssueListCommentsOptions{
		Sort:        gogithub.String("created"),
		Direction:   gogithub.String("asc"),
		ListOptions: gogithub.ListOptions{PerPage: 100},
	}
	for {
		page, response, err := th.client.Issues.ListComments(
			ctx, th.options.Org, th.options.Repo, nr, opts,
		)
		if err != nil {
			return nil, fmt.Errorf("fetching comments of issue #%d: %w", nr, err)
		}
		comments = append(comments, page...)

		if response.NextPage == 0 {
			break
		}
		opts.Page = response.NextPage
	}
	return comments, nil
}

// CreateTriage starts a new triage for a vulnerability
func (th *TriageHandler) CreateTriage(branch *api.Branch, vuln *api.Vulnerability) (*api.Triage, error) {
	if vuln.ID == "" {
		return nil, fmt.Errorf("unable to start triage process, vulnerability has no ID")
	}

	// Generate the Issue body
	body, err := th.generateIssueBody(branch, vuln)
	if err != nil {
		return nil, fmt.Errorf("generating traige message: %w", err)
	}

	manyRepos, err := th.tracksManyRepos(branch)
	if err != nil {
		return nil, err
	}

	// Call the GitHub API to create the issue
	title := generateIssueTitle(branch, vuln, manyRepos)
	labels := th.triageLabels(branch, manyRepos)
	if severity := th.severityLabel(vuln.Severity); severity != "" {
		labels = append(labels, severity)
	}
	if err := th.ensureLabels(context.Background(), labels); err != nil {
		return nil, err
	}
	issue, _, err := th.client.Issues.Create(context.Background(), th.options.Org, th.options.Repo, &gogithub.IssueRequest{
		Title:  &title,
		Body:   &body,
		Labels: &labels,
		//Assignee:    new(string),
		//State:       new(string),
		//StateReason: new(string),
		//Milestone:   new(int),
		///Assignees:   &[]string{},
	})
	if err != nil {
		return nil, fmt.Errorf("posting new issue: %w", err)
	}

	return &api.Triage{
		BackendID:     fmt.Sprintf("%d", issue.GetNumber()),
		Vulnerability: vuln,
		Branch:        branch,
		Status:        api.StatusWaitingForAsessment,
		Labels:        labels,
	}, nil
}

// defaultLabelColor is the grey GitHub gives to the labels it creates when
// they are first used. vexflow gives it to its labels that have no color of
// their own, as the repository labels.
const defaultLabelColor = "ededed"

// severityLabelColors are the colors of the severity labels
var severityLabelColors = map[api.Severity]string{
	api.SeverityCritical: "b60205",
	api.SeverityHigh:     "d93f0b",
	api.SeverityMedium:   "fbca04",
	api.SeverityLow:      "0e8a16",
}

// triageLabels returns the repository labels the triage issues of a branch
// must have.
// The repository label is only set when the triage repository tracks more
// than one repository (manyRepos).
func (th *TriageHandler) triageLabels(branch *api.Branch, manyRepos bool) []string {
	if !manyRepos || th.options.RepoLabelPrefix == "" || branch == nil || branch.Repository == "" {
		return []string{}
	}

	// The label only has the name of the repository, without host and org
	name := branch.Repository
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	label := th.options.RepoLabelPrefix + name
	if len(label) > maxLabelLength {
		logrus.Warnf("Not labeling triage issues with %q: label is longer than %d characters", label, maxLabelLength)
		return []string{}
	}
	return []string{label}
}

// severityLabel returns the label of a severity, or an empty string when the
// severity is not known or the severity labels are turned off.
func (th *TriageHandler) severityLabel(severity api.Severity) string {
	if th.options.SeverityLabelPrefix == "" || !slices.Contains(api.Severities, severity) {
		return ""
	}
	label := th.options.SeverityLabelPrefix + string(severity)
	if len(label) > maxLabelLength {
		logrus.Warnf("Not labeling triage issues with %q: label is longer than %d characters", label, maxLabelLength)
		return ""
	}
	return label
}

// labelColor returns the color of a label vexflow sets: the severity labels
// go from red (critical) to green (low), any other is grey.
func (th *TriageHandler) labelColor(label string) string {
	for severity, color := range severityLabelColors {
		if strings.EqualFold(label, th.severityLabel(severity)) {
			return color
		}
	}
	return defaultLabelColor
}

// ensureLabels creates the labels that are not defined in the triage
// repository yet, with the color vexflow gives them. Labels that exist are
// left as they are.
func (th *TriageHandler) ensureLabels(ctx context.Context, labels []string) error {
	if len(labels) == 0 {
		return nil
	}

	if th.labels == nil {
		defined := map[string]struct{}{}
		opts := &gogithub.ListOptions{PerPage: 100}
		for {
			page, response, err := th.client.Issues.ListLabels(ctx, th.options.Org, th.options.Repo, opts)
			if err != nil {
				return fmt.Errorf("listing labels of %s/%s: %w", th.options.Org, th.options.Repo, err)
			}
			for _, l := range page {
				defined[strings.ToLower(l.GetName())] = struct{}{}
			}
			if response.NextPage == 0 {
				break
			}
			opts.Page = response.NextPage
		}
		th.labels = defined
	}

	for _, label := range labels {
		if _, ok := th.labels[strings.ToLower(label)]; ok {
			continue
		}
		_, _, err := th.client.Issues.CreateLabel(ctx, th.options.Org, th.options.Repo, &gogithub.Label{
			Name:  gogithub.String(label),
			Color: gogithub.String(th.labelColor(label)),
		})
		// Another run may have created the label since we listed them
		if err != nil && !labelExists(err) {
			return fmt.Errorf("creating label %q: %w", label, err)
		}
		th.labels[strings.ToLower(label)] = struct{}{}
	}
	return nil
}

// labelExists returns true when the error of creating a label says the label
// is already defined.
func labelExists(err error) bool {
	var apiErr *gogithub.ErrorResponse
	if !errors.As(err, &apiErr) {
		return false
	}
	return slices.ContainsFunc(apiErr.Errors, func(e gogithub.Error) bool {
		return e.Code == "already_exists"
	})
}

// LabelTriage adds to the triage issue the labels it should have and are
// missing, creating those not defined in the triage repository. When the
// severity of the vulnerability is known, the labels of any other severity
// are removed from the issue. Returns true if the labels of the issue changed.
func (th *TriageHandler) LabelTriage(t *api.Triage) (bool, error) {
	if t.Branch == nil {
		return false, nil
	}

	manyRepos, err := th.tracksManyRepos(t.Branch)
	if err != nil {
		return false, err
	}

	wanted := th.triageLabels(t.Branch, manyRepos)
	stale := []string{}
	if t.Vulnerability != nil {
		if severity := th.severityLabel(t.Vulnerability.Severity); severity != "" {
			wanted = append(wanted, severity)
			for _, other := range api.Severities {
				label := th.severityLabel(other)
				if label == "" || strings.EqualFold(label, severity) {
					continue
				}
				for _, l := range t.Labels {
					if strings.EqualFold(l, label) {
						stale = append(stale, l)
					}
				}
			}
		}
	}

	missing := []string{}
	for _, label := range wanted {
		// GitHub label names are case insensitive
		if !slices.ContainsFunc(t.Labels, func(l string) bool {
			return strings.EqualFold(l, label)
		}) {
			missing = append(missing, label)
		}
	}
	if len(missing) == 0 && len(stale) == 0 {
		return false, nil
	}

	nr, err := getIssueNumber(t)
	if err != nil {
		return false, err
	}

	ctx := context.Background()
	if len(missing) > 0 {
		if err := th.ensureLabels(ctx, missing); err != nil {
			return false, err
		}
		if _, _, err := th.client.Issues.AddLabelsToIssue(
			ctx, th.options.Org, th.options.Repo, nr, missing,
		); err != nil {
			return false, fmt.Errorf("adding labels to issue #%d: %w", nr, err)
		}
		t.Labels = append(t.Labels, missing...)
	}

	for _, label := range stale {
		if _, err := th.client.Issues.RemoveLabelForIssue(
			ctx, th.options.Org, th.options.Repo, nr, label,
		); err != nil {
			return false, fmt.Errorf("removing label %q from issue #%d: %w", label, nr, err)
		}
		t.Labels = slices.DeleteFunc(t.Labels, func(l string) bool { return l == label })
	}
	return true, nil
}

// RefreshTriage regenerates the title and body of the triage issue from the
// latest data of the vulnerability, including the embedded machine readable
// data. The issue is only edited when either differs from what the issue has.
// Returns true when the issue was edited.
func (th *TriageHandler) RefreshTriage(t *api.Triage, vuln *api.Vulnerability) (bool, error) {
	nr, err := getIssueNumber(t)
	if err != nil {
		return false, err
	}

	if t.Branch == nil {
		return false, fmt.Errorf("triage in issue #%d has no branch data", nr)
	}

	body, err := th.generateIssueBody(t.Branch, vuln)
	if err != nil {
		return false, fmt.Errorf("generating triage message: %w", err)
	}

	manyRepos, err := th.tracksManyRepos(t.Branch)
	if err != nil {
		return false, err
	}

	issue, _, err := th.client.Issues.Get(context.Background(), th.options.Org, th.options.Repo, nr)
	if err != nil {
		return false, fmt.Errorf("fetching issue #%d: %w", nr, err)
	}

	// Only send the fields that changed
	edit := &gogithub.IssueRequest{}
	if title := generateIssueTitle(t.Branch, vuln, manyRepos); issue.GetTitle() != title {
		edit.Title = &title
	}
	if normalizeBody(issue.GetBody()) != normalizeBody(body) {
		edit.Body = &body
	}
	if edit.Title == nil && edit.Body == nil {
		return false, nil
	}

	if _, _, err := th.client.Issues.Edit(context.Background(), th.options.Org, th.options.Repo, nr, edit); err != nil {
		return false, fmt.Errorf("updating issue #%d: %w", nr, err)
	}
	return true, nil
}

// normalizeBody strips the differences GitHub may introduce when storing an
// issue body (line endings, surrounding whitespace) so that two bodies can be
// compared.
func normalizeBody(body string) string {
	return strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n"))
}

// ReadTriageStatus enriches a triage with data from the comment history
func (th *TriageHandler) ReadTriageStatus(t *api.Triage) error {
	if err := th.EnsureOwnersData(); err != nil {
		return err
	}

	nr, err := getIssueNumber(t)
	if err != nil {
		return err
	}

	// Read all the issue comments
	comments, err := th.listComments(context.Background(), nr)
	if err != nil {
		return fmt.Errorf("fetching issue data: %w", err)
	}

	logrus.Debugf("processing %d comments from issue %d", len(comments), nr)

	currentStatus := api.StatusWaitingForAsessment
	var lastSlashcommand, edited *api.SlashCommand
	editedIndex := 0
	for i, c := range comments {
		// 1. Check if the comment is a slash command:
		slashCommand, err := parseSlashCommand(c)
		if err != nil {
			logrus.Warnf("Ignoring comment #%d of issue #%d: parsing slash command: %v", i, nr, err)
			continue
		}

		if slashCommand != nil {
			// If the comment with the slash command is not from someone in
			// the OWNERS file, then we skip it. If this is the last comment
			// in the issue, at some point we should reply saying it will not
			// have any effect in the triage
			if !slices.Contains(th.Owners.Approvers, c.GetUser().GetLogin()) {
				logrus.Debugf("Ignoring comment #%d from %s as they are not in the OWNERS file", i, c.GetUser().GetLogin())
				if err := th.rejectComment(nr, c, i == len(comments)-1, fmt.Sprintf(
					"Unfortunately, @%s is not in the OWNERS file for this branch. Vexflow cannot react to the slash command.",
					c.GetUser().GetLogin(),
				)); err != nil {
					return err
				}
				continue
			}

			if err := validateSlashCommand(slashCommand); err != nil {
				logrus.Warnf("Ignoring invalid slash command %q from comment #%d: %s", slashCommand.Command, i, err)
				continue
			}

			// A comment can be edited by people other than its author and
			// GitHub keeps showing it as the author's. An edited command is
			// held back: it only counts if its statement was already
			// published, which a notice further down tells.
			if commentEdited(c) {
				edited, editedIndex = slashCommand, i
				continue
			}

			edited = nil
			currentStatus = api.StatusWaitingForStatement
			lastSlashcommand = slashCommand
			t.SlashCommands = append(t.SlashCommands, slashCommand)
			continue
		}

		// If not, check if its a publish notice from vexflow. Anyone can
		// comment in the issues, so a notice only counts when vexflow wrote
		// the comment.
		if !th.writtenByVexflow(c.GetUser()) {
			if strings.Contains(c.GetBody(), bodySeparatorNotice) {
				logrus.Warnf(
					"Ignoring publish notice in comment #%d of issue #%d: written by %q",
					i, nr, c.GetUser().GetLogin(),
				)
			}
			continue
		}

		notice, err := parsePublishNotice(c)
		if err != nil {
			logrus.Warnf("Ignoring publish notice in comment #%d of issue #%d: %v", i, nr, err)
			continue
		}
		if notice != nil {
			// The statement of an edited command was published before we
			// got here, there is nothing left to protect
			// (unless the notice is for an earlier command still waiting)
			if edited != nil && (lastSlashcommand == nil || lastSlashcommand.Notice != nil) {
				lastSlashcommand = edited
				t.SlashCommands = append(t.SlashCommands, edited)
				edited = nil
			}
			currentStatus = api.StatusWaitingForClose
			if lastSlashcommand != nil {
				if lastSlashcommand.Notice == nil {
					lastSlashcommand.Notice = notice
				}
				// Statements that don't conclude the triage send it back
				// to wait for a new assessment.
				if lastSlashcommand.KeepsTriageOpen() {
					currentStatus = api.StatusWaitingForAsessment
				}
			}
		}
	}

	// An edited command with no statement published is not acted upon
	if edited != nil {
		c := comments[editedIndex]
		logrus.Warnf(
			"Ignoring slash command %q in comment #%d of issue #%d: the comment was edited",
			edited.Command, editedIndex, nr,
		)
		if err := th.rejectComment(nr, c, editedIndex == len(comments)-1, fmt.Sprintf(
			"The comment of @%s with the slash command was edited after it was posted. "+
				"Vexflow does not act on edited comments as it cannot tell who changed them. "+
				"Please post the assessment again in a new comment.",
			c.GetUser().GetLogin(),
		)); err != nil {
			return err
		}
	}

	if t.Status != api.StatusClosed {
		t.Status = currentStatus
	}
	return nil
}

// commentEdited returns true when the comment was changed after it was posted
func commentEdited(c *gogithub.IssueComment) bool {
	return c.CreatedAt != nil && c.UpdatedAt != nil && c.GetUpdatedAt().After(c.GetCreatedAt().Time)
}

// rejectComment marks a comment with a slash command vexflow will not act on
// with a reaction. When it is the last comment of the issue, it also replies
// with the reason, so that the reply is only posted once.
func (th *TriageHandler) rejectComment(nr int, c *gogithub.IssueComment, last bool, reason string) error {
	// This only works with fine-grained tokens with issues;write
	// permissions. We try everytime even when it fails
	if _, _, err := th.client.Reactions.CreateCommentReaction(
		context.Background(), th.options.Org, th.options.Repo, c.GetID(), "confused",
	); err != nil {
		logrus.Debugf("Error creating reaction: %s", err)
	}
	if !last {
		return nil
	}
	if _, _, err := th.client.Issues.CreateComment(
		context.Background(), th.options.Org, th.options.Repo, nr,
		&gogithub.IssueComment{Body: gogithub.String(reason)},
	); err != nil {
		return fmt.Errorf("replying to comment in issue #%d: %w", nr, err)
	}
	return nil
}

// Parses the slash command data from an issue comment
func parseSlashCommand(c *gogithub.IssueComment) (*api.SlashCommand, error) { //nolint:unparam //  TODO Check valid command
	rawText := c.GetBody()
	if rawText == "" {
		return nil, nil
	}

	rawText = strings.TrimSpace(rawText)
	scanner := bufio.NewScanner(strings.NewReader(rawText))
	i := 0
	var firstLine, blurb string
	for scanner.Scan() {
		i++
		if i == 1 {
			firstLine = scanner.Text()
			continue
		}
		blurb += scanner.Text()
	}

	parts := strings.Split(strings.TrimSpace(firstLine), " ")
	if !strings.HasPrefix(parts[0], "/") {
		return nil, nil
	}

	return &api.SlashCommand{
		Command:      parts[0],
		Date:         c.CreatedAt.Time,
		Blurb:        strings.TrimSpace(blurb),
		AuthorHandle: c.GetUser().GetLogin(),
		Raw:          rawText,
	}, nil
}

// validateSlashCommand checks a slash command to ensure it is valid
func validateSlashCommand(cmd *api.SlashCommand) error {
	if cmd == nil {
		return fmt.Errorf("slash command is nil")
	}
	command, subcommand, _ := strings.Cut(cmd.Command, ":")
	switch command {
	case api.CommandAffected, api.CommandUnderInvestigation, api.CommandFixed:
		return nil
	case api.CommandNotAffected:
		if subcommand == "" {
			return errors.New("a not_affected status needs a status justfication label")
		}
		switch subcommand {
		case api.JustificationComponentNotPresent,
			api.JustificationVulnerableCodeNotPresent,
			api.JustificationVulnerableCodeNotInExecutePath,
			api.JustificationVulnerableCodeCannotBeControlledByAdversary,
			api.JustificationInlineMitigationsAlreadyExist:
			return nil
		default:
			return fmt.Errorf("invalid not_affected status justification label")
		}
	default:
		return fmt.Errorf("invalid slash command %q", command)
	}
}

// parsePublishNotice parses a VEX statement publishing notice from an issue comment
func parsePublishNotice(c *gogithub.IssueComment) (*api.StatementNotice, error) {
	rawBody := c.GetBody()
	if !strings.Contains(rawBody, bodySeparatorNotice) {
		return nil, nil
	}

	parts := strings.Split(rawBody, bodySeparatorNotice)
	if len(parts) < 2 {
		return nil, fmt.Errorf("parsing notice from comment")
	}

	notice := &api.StatementNotice{}
	if err := json.Unmarshal([]byte(parts[1]), notice); err != nil {
		return nil, fmt.Errorf("parsing statement notice json: %w", err)
	}

	return notice, nil
}

func getIssueNumber(t *api.Triage) (int, error) {
	var nr int
	if t.BackendID != "" {
		i, err := strconv.Atoi(t.BackendID)
		if err != nil {
			return 0, fmt.Errorf("parsing issue number")
		}
		nr = i
	}
	if nr == 0 {
		return 0, fmt.Errorf("issue number not found")
	}
	return nr, nil
}

// AppendPublishNotice appends publishing notices to the issue conversation
func (th *TriageHandler) AppendPublishNotice(t *api.Triage, notice *api.StatementNotice) error {
	nr, err := getIssueNumber(t)
	if err != nil {
		return err
	}

	cmd := t.LastCommand()
	if cmd == nil {
		return fmt.Errorf("unable to find last slash command in triage")
	}

	if cmd.Notice != nil {
		return fmt.Errorf("last slash command already has a publish notice")
	}

	// Generate the comment text
	commentText, err := generatePublishNoticeComment(t, notice)
	if err != nil {
		return fmt.Errorf("generating issue comment: %w", err)
	}

	// Publish comment to issue
	if _, _, err := th.client.Issues.CreateComment(
		context.Background(), th.options.Org, th.options.Repo, nr,
		&gogithub.IssueComment{
			Body: gogithub.String(commentText),
		},
	); err != nil {
		return fmt.Errorf("posting publishing notice comment: %w", err)
	}

	// Append notice to triage
	cmd.Notice = notice

	// Done
	return nil
}

// CloseTriage translates to closing the issue on github.
func (th *TriageHandler) CloseTriage(t *api.Triage) error {
	nr, err := getIssueNumber(t)
	if err != nil {
		return err
	}
	if _, _, err := th.client.Issues.Edit(context.Background(), th.options.Org, th.options.Repo, nr, &gogithub.IssueRequest{
		State:       gogithub.String("closed"),
		StateReason: gogithub.String("completed"),
	}); err != nil {
		return fmt.Errorf("closing issue #%d: %w", nr, err)
	}
	t.Status = api.StatusClosed
	return nil
}

// CloseTriageWithMessage closes an open triage leaving a comment before doing so.
func (th *TriageHandler) CloseTriageWithMessage(t *api.Triage, msg string) error {
	nr, err := getIssueNumber(t)
	if err != nil {
		return err
	}
	// Publish comment to issue
	if _, _, err := th.client.Issues.CreateComment(
		context.Background(), th.options.Org, th.options.Repo, nr,
		&gogithub.IssueComment{
			Body: gogithub.String(msg),
		},
	); err != nil {
		return fmt.Errorf("posting publishing notice comment: %w", err)
	}

	return th.CloseTriage(t)
}
