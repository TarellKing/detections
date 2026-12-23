# detections

Sigma rules grouped by attack. This is the companion detections repo for [detection-research](https://tarellking.github.io/detection-research/).

Each folder is one detection group. The folder name is the same slug the site uses in a writeup's `detectionGroup` field, so the research site can link to `https://github.com/TarellKing/detections/tree/main/<group-name>`. Each folder holds the group's Sigma rules (`*.yml`) and a `README.md` that is the detection report.

Rules stay experimental until they have been checked against live lab telemetry. Untested work is marked untested.

## Groups

| Group | Report |
| --- | --- |
| [1password-nov-2026](1password-nov-2026/) | Stolen GitHub CLI OAuth token, private repository cloning, and unreviewed release tags |

Research notes and writeups live on the [research site](https://tarellking.github.io/detection-research/). Source for that site: [TarellKing/detection-research](https://github.com/TarellKing/detection-research).
