# Contributing

Start from the [development setup](README.md#development). Run the public checks before submitting changes. Use synthetic test data you can redistribute. Do not attach case exports, dumps, API keys or personal paths.

For a new analyzer or interpretation rule, add a positive example and a counterexample, verify case isolation and explain the limits of the conclusion. Include the affected operating system, Python version and test results in the pull request. For UI changes include a screenshot from the fictional demo. Keep model routing evaluations separate from evidence accuracy.

The optional binary integration test uses local material excluded from version control. No private samples are required to contribute.

To improve Practice, propose a fictional case or a counterexample to an existing question. Each case has four questions, three choices per question, one unambiguous primary source, two progressive hints and a debrief. Explain how another student can verify the answer independently. Keep the answer key out of tutor replies. Test both a wrong source and a wrong conclusion.

## Practice labs

[Create and test a fictional case](docs/Creating-Cases.md).
