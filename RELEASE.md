# ClueSlate 0.8.0 Beta 5 — Digital forensics practice lab

Which poster appeared on the venue screen, and can a shared login tell you who put it there? In ClueSlate, you earn points for both your conclusion and the evidence you cite.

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

## Start on Windows x64

1. Check the Windows ZIP above and choose **Extract All** into a new folder.
2. Open **ClueSlate** and double-click **ClueSlate.bat**. Keep the setup window open.
3. Start **The wrong door**. Allow about five minutes. Practice works offline after setup.

## Inside the beta

- Five fictional investigations, 24 exhibits and 20 scored questions.
- Compare file hashes, reconstruct events across time zones and decide what conflicting records can establish.
- Ask the offline tutor for hints, revisit a cited record and retry while keeping your notes and best score.

After you submit a case, open the exhibit behind a plausible competing explanation for each question. The debrief shows why it looks convincing and where the evidence falls short.

## Feedback and limits

The tutor matches questions to prepared lessons. The answer key is public. This self-study beta has no independent validation for real investigations or learning outcomes. Progress stays in the local data folder. Keep earlier installs separate.

[Share feedback](https://github.com/Decinapse/ClueSlate/issues/new?template=student-feedback.md) with the case name, question number and the point where you got stuck. Use fictional data only.
