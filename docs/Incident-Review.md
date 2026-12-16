# Incident Review

These examples use an earlier lab called Night Run. Its files are outside this release. To generate a new fictional case, follow the [two-folder demo](../README.md#try-a-two-folder-case).

## Test with Night Run

Use your existing case, or import the two source folders separately and analyze them together with all analyzers enabled. Browser event links depend on prior analysis. Open Assistant and press Incident, Delivery, Disclosure, Elapsed time or Sender. Click a green line number for verified text, a finding ID for a browser record or an evidence ID for its acquisition record.

Try these questions individually.

- Which file was actually sent to the printer?
- Was unauthorized information disclosed?
- How many seconds elapsed between acceptance and the automated hold?
- Is the high-entropy file actually malicious?
- Can you determine who sent the file?
- Reconstruct the entire incident and cite supporting evidence.

For multiple jobs include a number, for example “Reconstruct incident job 741”. If a single job has preview, queue or hold records, the assistant focuses on that job by default. It shows up to 14 dated events with explicit time zones. It compares the recorded SHA-256 of accepted content to verified case copies and examines populated columns against a numbered ticket. It flags conflicting hashes, preview differences, multiple records, reversed timestamps and receipt disagreements. Browser matches by filename are leads only. A shared session cannot identify a human sender.

## Scope and limitations

This is a focused preview. Core uses the documented text limits in docs/Document-Review.md. CSV and TSV logs need a numeric job column plus action or status. Supported event names are preview, queue, queued, accepted, rejected and hold. Use utc, received_local or timestamp with an explicit UTC offset. Optional fields are station, local_name or filename, and sha256. Text holds follow the example “2026-01-01T01:00:30Z Job 38 Automated hold: check”. Numbered tickets use explicit field lists. Calibration assessment checks a same-folder approved sample and its expected SHA-256 on consecutive reference lines within the file size limit. A matching reference is not proof of safety. Unsupported schemas and missing records can leave gaps. Review originals before acting. Dashboard and exported briefs remain separate from the incident chat.

Core runs the five new shortcuts locally without the GGUF. Optional Qwen2.5-1.5B-Instruct Q4_K_M, quantized by bartowski, runs in process via llama-cpp-python 0.3.38. It classifies some less predictable questions and selects up to three sourced statements for AI draft. Generated choices are constrained to known labels or statement numbers. No unrestricted model prose is used for conclusions. This is an existing model, not fine-tuned on your cases. The 1,024-token model context receives a short question or a bounded list of statements. Opening the model can take several seconds. The app retains the loaded model until exit. Model source: https://huggingface.co/bartowski/Qwen2.5-1.5B-Instruct-GGUF

Test environment was Linux x64 with offscreen Qt. The Windows CPU wheel was downloaded and hashed, but Windows setup and 8 GB physical machines still need testing. Peak resident memory for one synthetic Night Run desktop test with AI draft was about 1.74 GiB. Large cases and other apps can use substantially more. To reproduce core tests, run python -m pytest -q with pytest installed and python scripts/check_device.py. Use python scripts/evaluate_core.py for the existing classifier test.
