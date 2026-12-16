# The wrong door

**Goal** — Explain why fans saw the wrong entrance and how much the shared console log tells you. Allow about five minutes. You can do the whole exercise in Practice without importing anything.

![The evidence reader, question, citation selector and offline tutor](investigation.png)

## Try it yourself

1. Open **Practice → The wrong door**. Switch between the draft, the approved file and the venue display. Which file tells you what was supposed to appear?
2. Click **Compare files**. Compare the display with each design. Add one space to the second copy, observe the changed fingerprint and undo the edit. The originals stay intact.
3. Read the session log. Write a sentence about the event it records, then a second sentence about what it leaves out.
4. For each question choose a conclusion and cite the strongest requested record. Try asking the tutor “What is a hash?” or “Who sent it?” The **Hint** button gives up to two prompts per question.
5. Choose **Submit case**. Use **View** in the debrief to inspect any source. Compare your notes with the explanation. **Try again** keeps your notes and best score.

<details>
<summary>Worked solution and scoring · spoilers</summary>

| Question | Supported answer | Primary record | Why |
| --- | --- | --- | --- |
| 1 | East Atrium | B · approved.txt | The final copy specifies the intended entrance. |
| 2 | draft.txt | A · draft.txt | The draft and display have matching bytes. The approved file differs. |
| 3 | The contents match at collection | C · screen.txt | Comparing the display with A establishes file identity. It leaves copying direction open. |
| 4 | No, the account was shared | D · session.log | The recorded account does not identify the crew member. |

Each conclusion earns 15 points and its designated citation earns another 10. Four correct pairs earn 100. A correct first answer citing A instead of B followed by three correct pairs earns 90. This is a self-study score. The answer key is public.

**Independent check.** Use **Export exhibits**, extract the ZIP to a new folder and open PowerShell in that folder.

```powershell
Get-FileHash -Algorithm SHA256 -Path .\draft.txt, .\approved.txt, .\screen.txt | Format-List Path, Hash
```

Compare the full digests. The first and third should agree. The app also compares the underlying bytes in its comparison dialog.

</details>

## For reviewers

The [exercise definitions](../clueslate/lab/cases.py), [scoring code](../clueslate/lab/progress.py), [tutor](../clueslate/lab/tutor.py) and [tests](../tests/test_practice.py) are separate. Follow the [development steps](../README.md#development) to run them. The [desktop check](../scripts/check_lab.py) completes all five scenarios in a temporary database and reopens a saved attempt.
