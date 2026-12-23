# 1Password November 2026: stolen GitHub CLI OAuth token to unreviewed release tags

**Status:** experimental. Untested. No isolated GitHub tenant or AWS account has been used for this group. Field names, token-type values, hit rates, and false-positive volume are unverified.

Related research note: [1Password November 2026 writeup](https://tarellking.github.io/detection-research/writeups/1password-nov-2026-github-oauth/).

## What happened

1Password published a technical analysis of a November 2026 incident. A person posing as a recruiter got a developer to run a coding challenge on a personal computer. 1Password reports that the download included malicious code, and that the actor later used an SSH session to reach the developer's corporate Linux device and steal a GitHub CLI OAuth token.

The stolen token had `gist`, `read:org`, `read:packages`, `repo`, and `workflow` scopes. 1Password reports that it worked from any network once copied. On 17 November 2026 the actor listed repositories and cloned private source. A second clone window followed on 19 November. Later the same day the actor overwrote a workflow on a new branch, ran it in a way that exposed encoded secrets in job logs, and pushed the tag `release/2026.11.19.dump-git`. Deployment workflows trusted tags matching the release pattern, so unreviewed code went to production. 1Password reports a rollback 24 minutes after the malicious version went live.

1Password has not named a threat group. Overlap with fake-interview tradecraft is context, not attribution.

An AWS access key found in a stolen repository was tested. A second key recovered from workflow logs was also tested. This group does not yet include an AWS rule. Any later CloudTrail logic should be written from lab events, not from reconstructed samples.

## Sources

- [Technical analysis of the November 2026 security incident](https://1password.com/blog/security-incident-technical-analysis-nov-2026)
- [November 2026 security incident: Root cause and remediation](https://1password.com/blog/security-incident-root-cause-remediation-nov-2026)
- [GitHub audit log events for organizations](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization)
- [Identifying audit log events performed by an access token](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/identifying-audit-log-events-performed-by-an-access-token)

Publicly reported user agents such as `credential-audit/1.0` and `repo-inventory/1.0` are hunt context. They are not used as rule logic.

## Required log sources

Both rules expect GitHub organization audit events (`product: github`, `service: audit`).

Git events (`git.clone`, `git.push`) are not shown in the audit-log web UI. On GitHub Enterprise Cloud they are available through the REST API, audit log streaming, or JSON/CSV export, and GitHub documents a seven-day retention window. Collect Git events before that window closes.

`git.clone` publishes `repository_public` and `programmatic_access_type`. `repo.download_zip` publishes `public_repo` and `visibility`, not `repository_public`. `git.push` publishes neither `ref` nor the tag name. Whether a given collector remaps those fields is untested here.

AWS CloudTrail is relevant to the incident, but no rule in this folder uses it yet.

## Rules

### `github_oauth_bulk_repo_clone.yml`

**GitHub Private Repository Clone via OAuth Token**  
ID: `8c3e1a72-4b9f-4d21-9e6a-1f0c7b5d2a84`  
Level: high. Status: experimental.

This rule matches a `git.clone` or `repo.download_zip` where `repository_public` is false and `programmatic_access_type` contains `OAuth`. It is a building block for the private-repository collection 1Password described. One matching event is not bulk theft. Distinct-repository or volume correlation is not in the rule and has not been lab-validated.

Because `repo.download_zip` does not publish `repository_public`, archive downloads may never match until the collector maps `public_repo` or `visibility` onto that field. That mapping is untested.

### `github_unreviewed_release_tag.yml`

**GitHub Release Tag Creation Outside Approved Review Path**  
ID: `2f7a9c14-6d80-4e3b-b1a5-9c4e8d7f0b26`  
Level: high. Status: experimental.

This rule matches `git.push` when `ref` looks like a release tag: it starts with `refs/tags/release/` or `release/`, or it starts with `refs/tags/` and contains `release`. The incident tag was `release/2026.11.19.dump-git`.

GitHub's published `git.push` field list does not include `ref`. If the ingest pipeline does not add the pushed ref, this rule will not fire. Confirm the field on live events before treating the rule as coverage.

## Known false positives

For the clone rule:

- Developers cloning private repositories with a GitHub CLI OAuth token
- Backup, mirroring, or code-search jobs that clone many private repositories
- CI that still authenticates with an OAuth token rather than a GitHub App or short-lived credential

For the release-tag rule:

- Approved release automation creating `release/` tags after a reviewed merge
- Maintainers cutting a legitimate hotfix tag that matches the release naming pattern
- Ingest pipelines that copy branch names into `ref` on ordinary `git.push` events

None of these have been measured in a lab tenant.

## Tuning notes

- Do not alert on a single private OAuth clone in an organization where `gh` is the normal client. Count distinct private repositories per actor or token over a short window, then review the noisy identities.
- Allowlist known backup, mirror, and code-search actors after you see their clone pattern.
- After confirming `ref` exists, allowlist the identities that create approved release tags. Keep the naming pattern aligned with the repositories you actually deploy from.
- GitHub CLI token theft is easier to scope if you can pivot on `hashed_token`. That pivot is hunt work, not part of these two rules.
- Leave both rules at `experimental` until clone events, OAuth token-type strings, and release-tag `ref` values have been recorded from an isolated organization.

## Untested

- Whether `programmatic_access_type` for a GitHub CLI OAuth token contains the string `OAuth`
- Whether legitimate `gh` clones produce the same field values as the incident path
- Whether `repo.download_zip` can match this clone rule without field remapping
- Whether any collector exposes `ref` on `git.push`
- Noise from ordinary developer clones, backup jobs, and approved release automation
- Any AWS identity or inventory detection for the reported access-key tests
