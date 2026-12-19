# ClueSlate

[Run Beta 7 on macOS 14 or newer (Apple Silicon and Intel)](docs/macOS.md)

**Beta 6 unsigned prerelease** | [Browser investigation](docs/preview/index.html) | [60-second tour](docs/preview/tour.mp4) | [Create a case](docs/Creating-Cases.md) | [Roadmap](ROADMAP.md)

Open the HTML file locally in a browser. For Windows x64, [download the Beta 6 executable and check its SHA-256](https://github.com/Decinapse/ClueSlate/releases/tag/v0.8.0-beta.6). Run ClueSlate.exe in a new writable folder. The launcher remains unsigned. First setup downloads around 93 MB. Keep Windows protections enabled.

Submit any practice case to unlock **Courtroom Mode**. Respond to the challenge with a claim, an exhibit and a written argument. This development branch saves drafts locally when you change questions. Submit testimony to include it in reports. The published Beta 6 still requires submission before switching questions. Review your reasoning against a prepared explanation. Written reasoning is self-reviewed. Original scores stay fixed.

## Code signing policy

Decinapse maintains the project and reviews and approves releases.

The maintainer is pursuing SignPath Foundation signing for future releases. This preview has no digital signature or endorsement. The maintainer reviews release source, checks the Windows build and approves release artifacts. Only ClueSlate's own executable is intended for signing. Third-party downloads are verified separately during setup.

Practice progress is local. Exported reports can include answers and testimony. Share them only with intended recipients. Setup contacts dependency hosts. Review optional model settings before using private data.

## Previous release

A concert venue sent fans to the wrong entrance. You have two poster drafts, a copy of the venue display and a log from a shared account. **Which file was shown? Can the log tell you who put it there?**

ClueSlate is a free digital forensics practice lab for Windows. Work through five fictional cases, choose a conclusion and cite the record that supports it. An offline tutor offers hints. After each case, compare your conclusion with a plausible alternative and see which evidence rules it out or leaves it unproven.

**Student beta 5** · Windows x64 · [MIT license](LICENSE) · No account, GPU or paid service required for practice

**[Download ClueSlate Beta 5 for Windows x64](https://github.com/Decinapse/ClueSlate/releases/download/v0.8.0-beta.5/ClueSlate-0.8.0-beta5-windows.zip)** (1.3 MB ZIP)

**Before you run it** — The launcher is unsigned, so Microsoft Defender SmartScreen may show “Windows protected your PC” or an unknown publisher. First setup downloads about 93 MB from Python.org and PyPI. Keep Windows protections on.

**SHA-256 for `ClueSlate-0.8.0-beta5-windows.zip`**

`dc3cfa92c63608892560a5a4239a81aa109fa3f020497f1c79def63a06d83781`

<details>
<summary>Check the ZIP in PowerShell before extracting it</summary>

Open PowerShell in the folder containing the ZIP and run

```powershell
(Get-FileHash -Algorithm SHA256 -LiteralPath '.\ClueSlate-0.8.0-beta5-windows.zip').Hash
```

Compare all 64 characters, ignoring capitalization. If they differ, stop and discard the file. A match confirms the ZIP matches this release. It cannot identify the publisher or guarantee safety.

</details>

[First case walkthrough](docs/First-Case.md) · [Run the tests](#development) · [Contribute](CONTRIBUTING.md) · [Privacy](SECURITY.md)

![ClueSlate practice screen with five cases, time estimates and progress](docs/practice.png)

## Start on Windows

1. Download the Windows ZIP above and check its SHA-256 before extracting it.
2. Choose **Extract All** into a new, writable folder. Open the extracted folder that contains **ClueSlate.bat**. Keep older copies separate to preserve their notes and scores.
3. Double-click **ClueSlate.bat**. Keep the setup window open while the launcher checks the downloaded dependencies and tests the practice lab and offline workbench. The runtime stays in this folder.
4. In **Practice**, start **The wrong door**. Compare the display with each design using **Compare files**. Try adding a space to a temporary copy and watch the fingerprint change.
5. Choose an answer and a source for each question. Try **Hint** or ask “What is a hash?” After the fourth question, select **Submit case**. Use **View** to reopen any record in the debrief.

Use the same launcher next time. Practice works offline after setup. If setup fails, check your connection and retry. After installation, **Check-ClueSlate.bat** tests the labs and workbench with temporary samples. See [troubleshooting](docs/Setup-Help.md) for details.

## Practice investigations

| Case | Skill | Estimated time |
| --- | --- | --- |
| The wrong door | Compare a venue display with two poster drafts | 5 min |
| Midnight relay | Reconstruct a radio handoff across time zones | 8 min |
| The extra column | Check a vendor delivery against a disclosure policy | 10 min |
| Static on air | Assess a scanner alert against a calibration reference | 12 min |
| The missing encore | Reconcile conflicting queue, gateway and receipt records | 15 min |

Each case has four questions. Each question awards 15 points for the conclusion and 10 for the designated source. The two hints per question are free. Each retry replaces the previous answers and keeps your notes, attempt count and best score. **Export exhibits** saves fictional files for independent inspection.

The [tutor](clueslate/lab/tutor.py) uses a small local text classifier to match questions to written explanations and case-specific hints. It has a limited vocabulary. It cannot generate arbitrary responses or grade essays. The answer key is included in the [case definitions](clueslate/lab/cases.py). Use it for self-study. This beta has yet to be evaluated with students.

Progress is shared by anyone using the same data folder. By default it lives in `data/clueslate.db`. Keep your extracted folder to retain progress. Give each student a separate copy. Keep notes private and share only the original clean ZIP. This release starts separately from TraceMind and does not migrate prior cases.

## Help test the beta

Try the first case without a walkthrough. Then tell us where you got stuck, which hint helped and whether you chose to try another case. Open a [Student feedback issue](https://github.com/Decinapse/ClueSlate/issues/new?template=student-feedback.md) with the fictional case name and question number. Keep personal details, real evidence and screenshots of private files out of public issues.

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

The automated checks cover all five investigations and the offline tutor. The [GitHub Actions workflow](.github/workflows/checks.yml) tests Python 3.12 and 3.13 on Windows and Linux. The Windows 3.12 job also runs the student installer from a clean checkout. Windows tests cover shortened folder names on drives that support them. The workbench check imports a synthetic empty PCAPNG file and verifies that analysis finishes and the window closes. One optional integration test requires private samples. These checks cover software behavior. Learning outcomes and forensic accuracy still need independent evaluation.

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

[Release notes](RELEASE.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Training notes](training/README.md) · [MIT license](LICENSE)
