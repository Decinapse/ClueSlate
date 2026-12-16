# Reproduce the training run

Use a separate checkout with the [optional CPU model](../docs/Optional-Model.md) installed. Run these commands from the ClueSlate repository root, where `main.py` lives. Use the same Python environment as the model. On Windows, replace `python` below with `.\.venv\Scripts\python.exe` if the environment is inactive.

The fit step replaces the tracked file `clueslate/ai/qwen_case.npz` in this checkout. Keep a clean copy if you want to compare results. The scripts use the synthetic examples in this directory and never read a case database.

    python training/extract.py
    python training/fit.py
    python training/evaluate.py
    python training/baseline.py

The first script caches hidden states and initial label logits in three NPZ files. The last script calls the original constrained-decoding implementation. CPU numerical differences can affect predictions. Evaluation labels and training examples were authored for this project. These are small synthetic tests, not evidence of real-world forensic accuracy.

For a frozen hidden vector h, Qwen provides the original logits z for the seven label prefixes. The adapter returns z + h @ delta + bias. Each label has a distinct first token. Fit minimizes multiclass cross entropy with a quadratic penalty using accelerated gradient descent in the span of the standardized training examples. Center and scale are folded into the saved delta and bias. Regularization is picked by the sum of four-fold accuracy on training rows and accuracy on the development split, breaking ties by training-fold log loss. Final held-out examples are used only for evaluation and overlap checks.

The first experiment used 176 training questions and single-letter category tags. It scored 36/44 against 37/44 for the previous router. That initial test became development data. The shipped experiment uses the original category words and 228 training questions. The final 56 prompts are separate. All examples are in this directory. Neither the draft selector nor the evidence rules are scored by this comparison.
