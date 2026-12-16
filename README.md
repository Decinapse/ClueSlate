# ClueSlate

**Practice digital forensics with five fictional investigations.** Inspect the files, decide what happened and cite the record that supports your conclusion. An offline tutor offers hints along the way. A scored debrief explains what each record can establish and what remains unknown.

**Student beta · v0.8.0-beta.2 · MIT · Windows x64 · No account, GPU or paid service required**

![ClueSlate practice screen with five cases, time estimates and progress](docs/practice.png)

[First case walkthrough](docs/First-Case.md) · [Run the tests](#development) · [Contribute](CONTRIBUTING.md) · [Privacy](SECURITY.md)

## Start on Windows

Download the Windows ZIP attached to the **v0.8.0-beta.2** pre-release from the repository’s **Releases** section. You can also use **Code → Download ZIP** to try the latest source.

1. Choose **Extract All** and pick a writable folder. Open the extracted **ClueSlate** folder.
2. Double-click **ClueSlate.bat**. First launch downloads about 93 MB from Python.org and the Python Package Index, checks each SHA-256 fingerprint and runs a temporary practice test. Leave the setup window open. The runtime stays in this folder.
3. Start **The wrong door**. Choose a file under Evidence. Try **Compare files**, including the extra-space experiment. Select both an answer and a source to move on.
4. Ask “What is a hash?” or use **Hint**. Submit the fourth answer to review your score. Choose **View** to reopen the record behind each answer.

Use the same launcher next time. Practice works offline after setup. To troubleshoot, retry setup on a working connection or run **Check-ClueSlate.bat** after installation. This beta uses an unsigned script launcher. No system Python installation is needed for the student path.

## Practice investigations

| Case | Skill | Estimated time |
| --- | --- | --- |
| The wrong door | Compare a venue display with two poster drafts | 5 min |
| Midnight relay | Reconstruct a radio handoff across time zones | 8 min |
| The extra column | Check a vendor delivery against a disclosure policy | 10 min |
| Static on air | Assess a scanner alert against a calibration reference | 12 min |
| The missing encore | Reconcile conflicting queue, gateway and receipt records | 15 min |

Each of four questions awards 15 points for the conclusion and 10 for the designated source. The two hints per question are free. Each retry replaces the previous answers and keeps your notes, attempt count and best score. **Export exhibits** saves fictional files for independent inspection.

The [tutor](clueslate/lab/tutor.py) uses a small local text classifier to match questions to written explanations and case-specific hints. It has a limited vocabulary. It cannot generate arbitrary responses or grade essays. The answer key is included in the [case definitions](clueslate/lab/cases.py). Use it for self-study. This beta has yet to be evaluated with students.

Progress is shared by anyone using the same data folder. By default it lives in `data/clueslate.db`. Keep your extracted folder to retain progress. Give each student a separate copy. Keep notes private and share only the original clean ZIP. This release starts separately from TraceMind and does not migrate prior cases.

## Help test the beta

Try the first case without a walkthrough. Then tell us where you got stuck, which hint helped and whether you chose to try another case. Open a **Student feedback** issue with the fictional case name and question number. Keep personal details, real evidence and screenshots of private files out of public issues.

## Optional workbench

The sidebar also offers analysis and reporting on your own authorized samples. The workbench Assistant has its own settings. Practice uses its built-in tutor regardless of those settings.

### Try a two-folder case

Optional developer exercise for the separate workspace. Complete the development setup below first.

Start the workbench with `.\.venv\Scripts\python.exe main.py`. No account, model download or GPU is required for Core.

From the project directory in PowerShell, generate a fictional handoff.

```powershell
.\.venv\Scripts\python.exe scripts\demo_transfer.py
```

1. Create a case and import the two printed paths, **Design** and **Vendor**, as separate folders under Evidence.
2. Run analysis on both. Open **Assistant → Transfers**, or ask “Did someone transfer confidential documents between these two computers?”
3. Check the cited queue and acceptance lines. The preview names `approved.csv`, but the accepted `batch.csv` matches `staff.csv`. Two records include an extra `internal_code` field. A hold follows acceptance by 42 seconds. The records cannot identify a person or prove anyone opened the file.
4. Choose **Reports → Generate Report**. The HTML report puts the matching paths side by side. The local transfer section is included even with AI narrative disabled.

For a negative control, generate another example, change the acceptance time to precede the queue **before import**, then repeat in a new case. The result should change to **Conflicting**. Changing the original after import does not change the managed copy.

## How it works

| Stage | What ClueSlate does | Where to inspect it |
| --- | --- | --- |
| Acquisition | Copies evidence, compares source and copy hashes and records custody events in SQLite | [Evidence store](clueslate/acquisition/evidence.py) |
| Analysis | Applies static file, browser, EVTX, Registry, network, memory and correlation checks | [Pipeline](analysis/pipeline.py) |
| Assistant | Uses a bundled text classifier, explicit question rules and case-scoped queries | [Core](clueslate/ai/core.py) |
| Transfer review | Rechecks managed files, compares queue and acceptance records, flags counterevidence and lists open questions | [Decision rules](clueslate/ai/transfers.py) |
| Reporting | Exports HTML or Markdown, including a fresh local transfer assessment | [Reports](clueslate/reporting/report.py) |

Try `Transfer review E1 E2 job 52`, `Find duplicate files`, `Who sent the file?` or `docs: ticket.txt`. Use the IDs from your case. A text link opens a normalized excerpt after verifying the managed file. HTML evidence links go to inventory entries. A document marker such as `[D7:3]` identifies file record 7, line 3 in the case.

## Scope and privacy

- This is a research and learning tool. Treat findings as leads and verify the originals. It has no independent forensic validation. Custody entries are local database records that a user with write access could alter.
- The transfer assessment targets the [documented structured log formats](docs/Transfer-Review.md). It cannot reconstruct arbitrary transfers from a disk image. Memory checks use string heuristics. The built-in PCAP and PCAPNG reader counts frames and summarizes IPv4 conversations. It reports a read error for a damaged block or a block larger than 16 MiB. Extra protocol details require Scapy. Filenames alone do not establish content identity.
- Core works offline after installation. The transfer decision is deterministic. An optional [Qwen classifier](docs/Optional-Model.md) can interpret some incident questions. Its accuracy on synthetic questions measures routing only. A separately configured model server can receive case content.
- Local data, chats and reports can contain sensitive information. Review [security and privacy](SECURITY.md) before importing evidence. Use synthetic data for public examples.

## Verification

The automated checks cover all five investigations and the offline tutor. The workbench check imports a synthetic empty PCAPNG file and verifies that analysis finishes and the window closes. One optional integration test requires private samples. These checks cover software behavior. Learning outcomes and forensic accuracy still need independent evaluation.

## Development

Use a clean environment. On Windows, run the following from the repository root.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q -rs
.\.venv\Scripts\python.exe scripts\check_lab.py
.\.venv\Scripts\python.exe scripts\check_device.py
.\.venv\Scripts\python.exe scripts\evaluate_core.py
```

On Linux, create the environment with `python3.12 -m venv .venv`, use `.venv/bin/python` and set `QT_QPA_PLATFORM=offscreen` for headless checks. The public suite generates synthetic evidence. One optional integration test skips without private EVTX and Registry samples. Those files are deliberately excluded.

[Release notes](RELEASE.md) · [Contributing](CONTRIBUTING.md) · [Training notes](training/README.md) · [MIT license](LICENSE)
