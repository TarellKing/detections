# 1Password November 2026 incident

**Status:** experimental. Checked against sample events only. Not validated against live EDR or GitHub audit telemetry.

Related research note: [1Password November 2026 writeup](https://tarellking.github.io/detection-research/writeups/1password-nov-2026-github-oauth/).

## What happened

A fake recruiter got a 1Password developer to run a coding challenge on a personal computer. 1Password reports that the threat actor then used an established SSH connection to reach the developer's corporate Linux device and stole a GitHub CLI OAuth token. The threat actor used the token to clone private repositories, expose workflow secrets, and push a release tag that deployed unreviewed code to production.

1Password has not named a threat group. It also has not published the SSH port, source address, authentication method, or commands. The SSH rules here are built from the reported behavior, not from published indicators.

## Sources

- [Technical analysis of the November 2026 security incident](https://1password.com/blog/security-incident-technical-analysis-nov-2026)
- [Root cause and remediation](https://1password.com/blog/security-incident-root-cause-remediation-nov-2026)
- [GitHub audit log events for organizations](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization)

## Required log sources

- **Linux EDR or Sysmon for Linux.** Process creation, and network connections that include inbound connections accepted by `sshd`. Some EDR products record outbound connections only.
- **sshd logs.** The syslog or journald messages from OpenSSH.
- **GitHub audit log stream.** Git events and workflow run events are not shown in the audit log web interface. Collect them through streaming, the REST API, or exports.
- **GitHub API request events.** These are off until an enterprise owner enables them in the stream settings, and GitHub streams only some endpoints.

## Rules

| File | What it matches | Level |
| --- | --- | --- |
| `linux_sshd_listener_started.yml` | sshd logs that it is listening on a non-loopback address | medium |
| `linux_sshd_service_enabled.yml` | SSH service or socket enabled or started, or the sshd daemon process | medium |
| `linux_sshd_inbound_private_ip.yml` | sshd accepts a connection from a private, link-local, or carrier-grade NAT address, on any port | medium |
| `linux_gh_cli_token_read.yml` | A command prints the GitHub CLI token or names its storage file | medium |
| `gh_cli_plaintext_oauth_token.yar` | A GitHub CLI `hosts.yml` file that stores an OAuth token in plain text | hunt |
| `github_oauth_bulk_repo_clone.yml` | One private repository clone or archive download with an OAuth token | low |
| `github_oauth_bulk_repo_clone_correlation.yml` | One token reaches 10 different private repositories in one hour | high |
| `github_token_recon_user_agents.yml` | Custom user agents that 1Password published | high |
| `github_unreviewed_release_tag.yml` | A push starts a workflow run from a `release/` ref, and the actor is not approved automation | high |

### Why the SSH rules are Sigma and not YARA

YARA matches the content of files and memory. An open listener and an inbound connection are events, so YARA cannot see them. Sigma converts to the query languages that EDR and SIEM products use for those events. The one YARA rule in this group looks for something that is a file: a GitHub token stored in plain text.

## Known false positives

None of these rates have been measured.

- Servers, bastions, and build hosts match all three SSH rules. Limit those rules to developer workstations.
- Developer scripts call `gh auth token` for legitimate reasons.
- A developer who sets up a new machine can clone 10 repositories in an hour.
- A maintainer who cuts a release by hand matches the release rule.

## Tuning notes

- Replace `REPLACE_WITH_RELEASE_AUTOMATION_ACTOR` in `github_unreviewed_release_tag.yml` before use.
- Change the `release/` prefix to match the patterns that start your deployments.
- Add approved bastion and management addresses as a filter in `linux_sshd_inbound_private_ip.yml`.
- Treat an inbound SSH session followed by a GitHub CLI token read on the same host as higher priority than either event alone.

## Tested so far

- `sigma check` reported no errors or issues. The ATT&CK tag check runs in this repository's CI.
- Each rule was converted to SQL and run against hand-written events that should match and events that should not. The listener rule was evaluated directly on log text.
- The listener rule matched log output from a real OpenSSH server on a non-loopback address, and did not match one bound to loopback.
- The YARA rule was run against hand-written `hosts.yml` samples with a fake token.

## Untested

- Every field name and value on live EDR and GitHub audit events
- Whether `head_branch` holds the tag name when a tag push starts a workflow run
- The exact text of `programmatic_access_type` for a GitHub CLI token
- The clone threshold and time window
- `sshd-session` as the connection owner on newer OpenSSH versions
- Systemd socket activation in the listener rule, which it is not expected to cover
