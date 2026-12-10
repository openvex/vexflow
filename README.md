# vexflow

### Manage Vulnerability Impact Information

<img src="https://avatars.githubusercontent.com/u/121361164?s=200&v=4" align="right" style="margin: 2em;">

Vexflow handles the lifecycle of VEX information for projects through GitHub 
issues. It keeps track of vulnerabilities that show up in your dependencies
and manages a triaging process where maintainers assess the vulnerability's
impact on the project and communicate it through signed OpenVEX attestations.

Vexflow generates VEX data in the [OpenVEX](https://github.com/openvex) format
and publishes the generated documents attested in [In-Toto](https://in-toto.io/)
attestations signed with [Sigstore](https://www.sigstore.dev/).

Note that while vexflow is almost feature complete, it is still experimental. But
please try it and report back any issues you find.

## Triage Process Lifecycle

When new vulnerabilities are discovered in the monitored branches,
vexflow opens a new triage issue. As long as the vulnerability is
present in the branch, the issue remains open waiting for an assessment
from the authorized maintainers.

Using vexflow's chatops interface, maintainers create an assessment using one
of the recognized slash commands:

```
/fixed

/affected

/under_investigation

/not_affected:component_not_present
/not_affected:vulnerable_code_not_present
/not_affected:vulnerable_code_not_in_execute_path
/not_affected:vulnerable_code_cannot_be_controlled_by_adversary
/not_affected:inline_mitigations_already_exist
```

After registering an assessment, `vexflow` translates the comment into an
OpenVEX document that is signed and published to the specified location.
The triage issue is then closed, except after `/under_investigation`: the
statement is published but the issue stays open, waiting for one of the other
commands with the final assessment.

### Triage Lifecycle Overview

```mermaid
flowchart TD
    A(New Vulnerability) -->|Webhook| B(Open New<br>Triage Process) --> C(Wait For Event)
    C ---->|Periodic<br>Rescan| Q{Vulnerability<br>Still Found?} ---->|Yes| C
    Q -->|No| CL(Close)
    C -->|"Assessment <br> (Slash Command)"| PS[Generate<br>VEX Statement] -->|under_investigation| C
    PS --> |affected| CL
    PS --> |not_affected| CL
    PS --> G(Write + Sign<br>Attestation) --> PA(Publish)
```

### Triage Repository

By default, vexflow will look for a .vexflow repository in
the same organization of the monitored project. In this 
repository, vexflow will open the triage issues and will 
look for information about the authorized maintainers. The
triage repo can be overwritten using the `--triage-repo` 
flag.

When the triage repository tracks more than one project, vexflow names
the repository in the title of each triage issue and labels it with the
name of the repository it is for (`repo:name`), so that the issues can be
filtered. Titles and labels of existing issues are brought up to date on
every run. The label prefix can be changed with the
`--repo-label-prefix` flag or the `repo_label_prefix` key of the
configuration file; setting it to an empty string turns the labels off.

After each scan, vexflow also labels the open triage issues with the
severity of their vulnerability when the scanner knows it:
`severity/critical`, `severity/high`, `severity/medium` or
`severity/low`, colored from red to green. If the severity changes, the
label is replaced. The prefix can be changed with the
`--severity-label-prefix` flag; setting it to an empty string turns
these labels off. vexflow creates the labels it needs in the triage
repository and leaves the ones already defined there as they are.

vexflow does not act on a slash command in a comment that was edited
after it was posted: GitHub lets repository admins edit the comments of
others and keeps showing them as the original author's. To change an
assessment, post it again in a new comment.

Anyone can open issues and comment in a public triage repository, so
vexflow only takes as triages the issues it opened itself, and only
trusts the notices of published statements it wrote itself. By default
that is `github-actions[bot]`, the account of the token GitHub Actions
gives to a workflow. When vexflow runs with another token, name its
account with the `--triage-author` flag.

The VEX statements vexflow reads back from the triage repository, to
assemble a document or to check what is already assessed, are verified
first: only those with a valid signature from a trusted identity count.
By default that is the
[triage reusable workflow](https://github.com/openvex/actions) called
from a workflow of the triage repository. When the statements are
signed some other way, name the identities to trust, the triage signers,
with the `--triage-signer` flag (it can be repeated), for example
`--triage-signer 'sigstore::https://accounts.google.com::someone@example.com'`.

To specify the authorized maintainers, vexflow will look for a 
Kubernetes/Prow-style OWNERS YAML file. Anyone listed  under the 
`approvers` section will be able to assess vulnerabilities 
(and issue VEX documents).

Here is an example of the 
[OWNERS file format](https://www.kubernetes.dev/docs/guide/owners/):

```
approvers:
  - alice
  - bob     # this is a comment
```



## Plugging into Vexflow

The vexflow triage manager is designed to be pluggable, it can support more
security scanners as well as other publishers for the VEX documents it generates.

By default, vexflow uses OSV scanner to find vulnerabilities in your branches.
The code includes a version that shells out to run the osv-binary as an example
of integrating with other tools. If you want to add support for more scanners
simply implement the `api.Scanner` interface and swap the default osv scanner or
add it, we have de-duplication logic so vulnerabilities from multiple scanners
can be returned.

Vex document publishing can be swapped out for another backend by implementing the
`api.VexPublisher` interface. The default publisher signs attested VEX documents
and hosts them in the GitHub attestation store, but other backends could be
added as long as they satisfy the interface.

### License

Vexflow is Copyright by The OpenVEX Authors and released under the Apache 2.0
license. If you are using vexflow, please let us know! Also, feel free to file
issues or improve the project by opening a pull request.


