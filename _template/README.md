# TEMPLATE: detection group report

This folder is a template, not a detection group. Copy it to `<group-name>/` at the repo root. Use the same slug as the writeup `detectionGroup` field so the research site can link to `https://github.com/TarellKing/detections/tree/main/<group-name>`.

Replace every placeholder. Do not invent telemetry, hit rates, or validation results. If something has not been tested, say it is untested.

**Status:** experimental. Untested.

Related research note: link the matching writeup on [detection-research](https://tarellking.github.io/detection-research/).

## What happened

Describe the attack in plain language. Stick to cited public reporting or lab notes you actually collected. Separate confirmed facts from planned work.

## Sources

- Public report title and URL
- Vendor or platform documentation used for field names

## Required log sources

Name the products, services, and event types the rules need. Call out missing fields, short retention, or collector gaps.

## Rules

### `example_rule.yml`

**Short detection title**  
ID: replace with a new UUID  
Level: medium. Status: experimental.

Say what the rule matches, what it does not prove, and which fields still need to be confirmed on live events.

## Known false positives

- Legitimate activity that can match
- Automation or admin jobs that look similar

If these have not been measured, say so.

## Tuning notes

- How to reduce noise after you have seen real events
- What to allowlist, and only after validation
- What correlation is still missing

## Untested

- Field names and values that still need lab confirmation
- Expected noise that has not been measured
- Coverage this group does not claim yet
