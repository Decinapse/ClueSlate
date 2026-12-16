# Document Review

These examples describe the earlier Night Run lab. For the included fictional case use [the demo guide](../README.md).

## Try it

Choose built-in Core under Settings, select your case and open Assistant. Click Compare exports or type “Which fields did the organizer authorize? Which export best fits the ticket?” Tap a green line number to check its source in the read-only viewer. The blue evidence ID opens its acquisition record. Document questions use stored evidence copies even if the original download was moved. No reanalysis is required. Existing chat answers are snapshots. Ask again to run a new check.

- docs: job-741.txt shows the first eight lines of a named file.
- docs: automated hold ranks text snippets by shared words.
- Which fields were allowed in E1? restricts the comparison to an evidence ID. Substitute your own ID.
- search: download continues to search analyzer findings.

## Scope

The existing classifier handles general case tasks. New local rules read text and compare explicit permission lists with the first physical line of CSV and TSV files. Examples include “Allowed fields: Code, Name” and “Only Code and Name may be sent”. Reordered columns can match. A unique leading word of at least three characters can stand for a longer field. Check abbreviated names manually. This is a header comparison only. It cannot prove authorization, identify the sender, verify row contents or establish what was delivered. Conflicting recognized lists cause a warning. Unrecognized conditions or implied restrictions can be missed. Keep different jobs separate when possible.

Only ready items with recorded SHA-256 values under the managed evidence folder are eligible. The reader checks hashes before showing source text. TXT, LOG, MD, CSV and TSV are supported in UTF-8 or BOM-marked UTF-16. No PDF, office document, image or OCR interpretation. Limits per request are 256 candidate files, 2 MiB per file and 16 MiB total, with a line-break cap and bounded excerpts. The viewer normalizes whitespace and punctuation, showing up to 21 lines, 2,000 characters per line. Use the original evidence for exact bytes. A changed or missing copy may invalidate a saved link.

Excerpts and questions are saved in the local case chat. New Core exchanges are excluded from optional server chat history. Server mode sends its own prompts and case context to the configured endpoint. Use Core for offline work.

## Checks

Run python -m pytest -q with pytest available, python scripts/check_device.py and python scripts/evaluate_core.py. Windows setup includes the device check. The Night Run package's Check-Lab.bat can still run against this version.
