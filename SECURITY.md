# Security and case privacy

Work only on material you have permission to examine. Prefer copies and isolated lab environments. Parsers and third-party dependencies handle untrusted input. ClueSlate does not sandbox those parsers or provide write blocking, disk imaging, encrypted storage or tamper-proof audit records.

Core works locally. Server mode sends case context to the configured endpoint. Confirm the destination and data-handling policy first. New settings saves omit the model server key. Enter it again each session. Older installations and backups may retain keys in their own configuration files. Protect them and rotate any exposed credentials.

Keep case folders outside your source checkout when possible. Never publish runtime data, imported material, database journals, exports, real logs, screenshots of real cases or private configuration. Reports can contain names, full local paths and sensitive excerpts. Review a copy before sharing it.

For security concerns, use private vulnerability reporting if the repository offers it. Otherwise ask the maintainer for a private contact channel without posting sensitive details or case files. Use synthetic reproductions.
