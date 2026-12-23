# 1Password November 2026 incident

**Status:** experimental. Checked against sample events only, not live macOS EDR telemetry.

Related research note: [1Password November 2026 writeup](https://tarellking.github.io/detection-research/writeups/1password-nov-2026-github-oauth/).

## What happened

A fake recruiter got a 1Password developer to run a coding challenge on a personal computer. 1Password reports that the threat actor then used an established SSH connection to reach the developer's corporate Linux device and stole a GitHub CLI OAuth token.

1Password has not published the SSH port, source address, or authentication method. These rules apply the reported behavior to Macs. They are not built from published indicators.

## Sources

- [Technical analysis of the November 2026 security incident](https://1password.com/blog/security-incident-technical-analysis-nov-2026)
- [Root cause and remediation](https://1password.com/blog/security-incident-root-cause-remediation-nov-2026)

## Required log sources

macOS EDR with process creation events, and network events that include inbound connections. Some EDR products record outbound connections only.

## Rules

| File | What it matches |
| --- | --- |
| `macos_ssh_listener_opened.yml` | A command turns on Remote Login, or sshd starts as its own server |
| `macos_sshd_inbound_private_ip.yml` | A Mac accepts SSH from a private, link-local, or carrier-grade NAT address |

## Known false positives

IT scripts, approved bastions, and Mac build hosts can match. Rates have not been measured.

## Tuning notes

- Limit both rules to employee Macs that should not accept SSH.
- Add approved bastion addresses as a filter in `macos_sshd_inbound_private_ip.yml`.

## Untested

- Field names and values on live EDR events, including which process owns an inbound SSH connection
- Remote Login turned on in System Settings, which the listener rule does not cover. The osquery `sharing_preferences` table has a `remote_login` column that can check for it.
