# How to interpret a transfer review

Use **Assistant → Transfers** with built-in Core. For broad comparisons, ask “Which files connect these sources?” Use `Transfer review E1 E2 job 52` to constrain the review. The report always covers the case and does not inherit a chat filter. If multiple jobs have queue, preview or hold records, select a job in chat. When exactly one has such activity it takes priority over acceptance-only jobs.

## Decision rules

| Label | Meaning |
| --- | --- |
| Corroborated | One queue and one acceptance for the job, ordered with explicit time zones, agree on a full SHA-256. Each log's distinct evidence item contains a matching reverified copy. |
| Conflicting | The digests disagree, acceptance precedes queueing, or a supported receipt, hold or rejection conflicts with the sequence. |
| Limited | Logs agree but the review is partial or lacks matching copies from two distinct sources. |
| Unresolved | Required records, hashes or timestamps are ambiguous or missing. Identical copies alone fall here. |

These labels describe support for a specific sequence. They are not statistical confidence scores. A different preview is a discrepancy worth reviewing and can coexist with a corroborated queue and acceptance. An attacker or a test author can create consistent files and logs. Independent source authenticity, device identity, operator, intent, confidentiality and subsequent use all require separate checks.

## Supported inputs

Use a CSV or TSV with a numeric `job` and `action` or `status`. Supported actions are preview, queue, queued, accepted, rejected and hold. Include a time with an explicit zone in `utc`, `received_local` or `timestamp`, and the 64-character `sha256` value. Optional columns include `station`, `local_name` and `filename`. The [demo generator](../scripts/demo_transfer.py) shows the exact format, a field policy and a text hold. The header comparison checks extra populated columns, without evaluating the meaning of cell contents. See [incident formats](Incident-Review.md) for more examples.

Transfer review checks up to 256 file records, 2 MiB each, 16 MiB total. Unsupported binary formats are compared by hash only. Text interpretation covers TXT, LOG, MD, CSV and TSV with UTF-8 or BOM-marked UTF-16. Unrecognized schemas can leave gaps. It shows up to 12 shared digests, one path per evidence item for up to six items per digest, and 20 sequence entries. Browser activity comes from saved analysis findings matched by source and basename. Rerun analysis for new imports.

The scanner classifies a bounded sample of standalone 64-digit hexadecimal strings as possible references. Only exact matches to indexed hashes in ready items receive paths. Ordinary Base64 candidates remain visible. Historical findings are retained, so use a new case for before-and-after comparisons.
