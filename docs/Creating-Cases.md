# Creating a ClueSlate investigation

Choose **Classroom** in Practice investigations. Select a built-in assignment or **Custom case builder**. The editor starts with a complete JSON example. Save a copy before testing it. To reopen an edited case for authoring, paste its JSON into the editor. Use **Test case** to check it as a student.

## Write the case

1. Use fictional names, dates and records. Give the case a name, a skill, a level, a duration in minutes, a brief and a takeaway.
2. Supply two to six exhibits. Use unique simple filenames ending in .txt, .log or .csv. Each needs an origin and text data. Keep the whole assignment under 256 KB.
3. Write four questions. Each needs a prompt, three distinct short choices, a correct choice index from 0 to 2, a citation letter from A onward, two hints and a reason. The first hint should suggest a method. The second should narrow the search.
4. For each alternative, choose a different answer index, cite its most persuasive exhibit and explain where the inference breaks down. Consider an accurate observation that invites an unsupported conclusion.
5. Include dates and explicit UTC offsets for events that can be compared. Check that ambiguous records remain unplaced.

## Use it in class

Share the assignment JSON with students. They open it from **Classroom ? Open assignment**. Reopening the same assignment resumes saved progress. Changing the case content creates a separate practice record. Built-in assignments use normal practice progress.

After submission, students can select **Courtroom Mode** to submit testimony, then **Export for instructor**. Share result files separately. The instructor selects them together in **Instructor dashboard**. Every selected valid file counts once, including repeat submissions. Compare results for one assignment at a time.

Answer keys are visible. Results are self-reported and editable. This is a practice tool. Avoid real personal details in aliases, testimony and fictional exhibits. Exports include the alias, answers, confidence, hints, explanations and submitted testimony. Notes and notebook hypotheses stay local.

## Contribute

Open an issue describing the forensic skill and the alternative explanation. For a pull request, include the fictional assignment, an independent check of the expected answers, and a walkthrough of a plausible wrong interpretation. Run the practice and training tests before submitting.
