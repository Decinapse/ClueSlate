# Optional CPU model

Practice and Core work without this model. These optional steps add a CPU classifier to the workbench. Use 64-bit Windows with 64-bit Python 3.12. The model download is about 986 MB in addition to the runtime. The installer checks for 1.2 GB of free space before downloading the weights.

1. In a fresh copy, run `Setup-Windows.bat` and close the app when it opens.
2. Run `Setup-Local-AI.bat` with internet access, then `Check-Tuned-AI.bat`.
3. In PowerShell at the repository root, run `.\.venv\Scripts\python.exe main.py`. This selects the developer environment even if the student runtime is also present.
4. Keep **Core** selected and choose **Ask tuned AI** in Assistant.

## Try a question

- Which version made it to the shop?
- How many seconds elapsed between acceptance and the automated hold?
- Can you determine who sent the file?

Ask tuned AI chooses the investigation task. Check its heading before using the answer. Click a cited line to check the source. This is a single-question model. Include the job number if your case has multiple jobs. Use the regular buttons for browsing, hash inventory, document excerpts or comparing allowed fields. The existing AI draft feature uses the original Qwen generation path to select sourced statements.

For supported record schemas see [Incident review](Incident-Review.md). For managed-file limits see [Document review](Document-Review.md). The model cannot establish guilt, read unsupported evidence formats or replace an examiner. Questions and excerpts remain in the case chat. Optional server mode is separate and can send prompts to the configured endpoint.

## Scope of the training

The learned projection adjusts the seven first-token scores for delivery, elapsed time, disclosure, sender attribution, entropy assessment, reconstruction and other. Core still obtains the answer from the case. No real investigations, private chat history or Night Run evidence files were used for training. The synthetic examples reflect the same kinds of questions as that lab.

The update is specific to Qwen2.5-1.5B-Instruct Q4_K_M from the [model installer](../scripts/setup_local.py) and llama-cpp-python 0.3.38. The target is a 1,536-by-7 decoder output update plus seven biases (10,759 trainable values). This is task-specific output-layer fine-tuning. The base transformer, tied input embeddings, GGUF file and free-form generation weights stay frozen. The adapter is applied in ClueSlate after obtaining the last hidden state. Loading the base model in a separate chat application will not activate it.

## Historical validation on 0.6.0

The 0.5.0 prompt-based model routed 51 of 56 held-out synthetic questions correctly. The new output adapter routed 54 of 56. These counts measure category choice, not factual accuracy, reliability in real cases or the quality of generated reports. The raw model missed a spreadsheet question and a request to determine guilt. The application independently blocks explicit guilt requests before tuned inference. See the [missed examples](../training/evaluation.txt) and [reproduction instructions](../training/README.md).

All six Night Run smoke prompts reached their intended category on a Linux CPU with the model installed. The desktop workflow was tested with Qt offscreen, including switching between the tuned classifier and the existing draft generator. The automated regression suite passed 97 tests. Windows execution remains unverified here.
