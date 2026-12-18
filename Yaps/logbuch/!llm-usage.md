## This file documents direct LLM usage related to the project. Insignificant code completion suggestions are omitted for brevity

Please note that LLMs were used thoughtfully throughout this. Recent SOTA models were prioritized in order to reduce the likelihood of hallucinations and improve overall output quality.

The models used were mainly:

- GPT-5.6 Sol
- GPT-6 Astra
- GPT-6.1 Sol
- Gemini 4 Argon
- Gemini 4 Neon

On higher reasoning efforts where applicable.

Rationale:

For reference, Artificial Analysis evaluation compares these models with three popular lower latency models currently available on the market:, GPT6 Luna Thinking (medium) and Instant + Gemini 3.5 Flash-Lite. 
AA benchmarks show the models used in this work perform significantly better across the included intelligence benchmarks:

https://artificialanalysis.ai/models?models=gpt-6-1-sol-xhigh%2Cgemini-3-5-flash-lite%2Cgpt-6-astra-xhigh%2Cgpt-6-luna-medium%2Cgpt-5-6-sol-medium%2Cgpt-5-6-sol-high%2Cgemini-4-neon-high%2Cgpt-5-5-instant-06-26%2Cgemini-4-argon%2Cgpt-5-6-sol-xhigh%2Cgpt-6-astra-high%2Cgemini-4-hydrogen-medium%2Cgpt-6-luna-non-reasoning&omniscience=omniscience-index#artificial-analysis-intelligence-index-chart

It is also recommended to review the AA Omniscience Accuracy results, which focus more specifically on factual accuracy and the tendency of models to produce incorrect information:

https://artificialanalysis.ai/evaluations/omniscience?models=gemini-4-neon-high%2Cgpt-6-astra-xhigh%2Cgpt-6-astra-high%2Cgpt-6-1-sol-xhigh%2Cgemini-4-argon%2Cgemini-4-hydrogen-medium%2Cgpt-6-luna-medium%2Cgemini-3-5-flash-lite%2Cgpt-6-luna-non-reasoning#omniscience-accuracy-tabs

Yet this does not guarantee absolutely no hallucinations, it's still a significant step up from the "standard" models.

Moreover custom instructions were set up to prevent typical unwanted behavior, this includes the "Professional" tone in the OpenAI chat interface, alongside custom instructions which read as follows:
"Do not agree with the user by default. Evaluate claims independently, identify weak assumptions or counterarguments, and correct errors directly but respectfully, if situation requires with an explanation. Prioritize accuracy and reasoning over validation, while avoiding disagreement for its own sake."

#### Schema:
Date: <br>
Tool/model: <br>
Purpose: <br>
Prompt summary: <br>
Output used: <br>
How it was verified: <br>
Affected section or commit: <br>
Link: <br>

Free spaces to delete on lines add
---
---
---
---
---
---
---
---
--- Align this with line 50

### 29.07.2026

Date: 29.07.2026 / ~22:00

Tool/model: OpenAI GPT 5.6 Sol Codex on Extra High Thinking Effort.

Purpose: Create a timesaver script, which does not impact the project.

Prompt summary: A singlefile Python Tkinter script with three tabs to automate logbook entry creation, streamline LLM usage logging with specific time-rounding and dropdowns, and calculate document statistics based on detailed academic formatting guidelines.

Output used: documentation_helper.py

How it was verified: Manually running and testing

Link: Codex chats cannot be shared. May export JSON log on request.
Updated on 13.12.2026 to switch to citation keys, by Gemini 4 Neon on High Thinking effort.
---

### 16.09.2026

Date: 16.09.2026 / ~19:30

Tool/model: OpenAI GPT 6 Astra on High Thinking Effort.

Purpose: Understand the specifics and nature of "wissenschafts-propädeutischen Charakter" as well as generally get acquainted with how papers in CS work.

Prompt summary: Understand and explain the scientific research and writing process for a (small) computer science research paper, from research question and empirical evidence to methodology, evaluation, and paper structure.

How it was verified: Testing random claims by visiting and rereading the cited source (and estimating trustworthiness of the source)

Link: https://chatgpt.com/share/6ae35f5a-1df8-83ed-a7c2-b715466044d8

---

### 01.10.2026

Date: 01.10.2026 / ~19:00

Tool/model: OpenAI GPT 6.1 Sol on High Thinking Effort.

Purpose: Credibility of an Individual and Confidence in his statement

Prompt summary: Would you consider @LowLevelTV on youtube a "recognized authority"?
To what extent would you agree on the statement that String inspection is quite commonly used during the initial stages of observing a binary

Link: https://chatgpt.com/share/6abe9478-daac-83ed-ac4a-8a2d98493481

---

### 20.10.2026

Date: 20.10.2026 / ~23:00

Tool/model: Google Gemini 4 Argon on High Thinking Effort.

Purpose: Verify that my assumption on space allocation for strings is expensive.

Prompt summary: How expensive is allocation for strings?

Output used: The "Reallocation Scenario" table gave an overview that it's relatively expensive.

How it was verified: Verified through its cited sources.

Link: https://share.gemini.google/udwPxtebCRkF

---

### 28.10.2026

Date: 28.10.2026 / ~16:30

Tool/model: Google Gemini 4 Argon on High Thinking Effort.

Purpose: Present documentation is old and slightly confusing. Needed a better lookup table for what does what on HexRays AST

Prompt summary: "List me every statement or expression used in IDA ctree
like with cit_ cot_ and shortly explain them"

How it was verified: Prior reading of the sources would alert if something completely wrong was hallucinated
+ spot checked the provided information against the sources

Link: https://share.gemini.google/xO1NS7hZSPzW

---

### 07.11.2026

Date: 07.11.2026 / ~01:00

Tool/model: OpenAI GPT 6.1 Sol on Extra High Thinking Effort.

Purpose: Get unbiased testing material.

Prompt summary: I need you to independently create a reproducible benchmark suite of 32 harmless test binaries. [...]

Note: because of compute quota reasons this prompt was scheduled to run automatically on Nov 7 to not interfere with other scheduled jobs. The prompt was written on 28.10.2026 and the output was used on 05.12.2026

Output used: rust-url-recovery-benchmark.zip

Link: https://chatgpt.com/share/6b156c76-c190-83ed-b98a-7992cfb645e9

---

### 09.12.2026

Date: 09.12.2026 / ~20:30

Tool/model: Google Gemini 4 Neon on High Thinking Effort.

Purpose: Get a better understanding and directions for UTF-16LE

Prompt summary: Explain how to reliably extract UTF-16 strings from function calls without false positives.

Output used: All info, especially suggestions from point 3 "Three-Stage Fallback for (ptr, count, callee)"

How it was verified: Verified against UTF-16LE benchmark fixtures

Link: https://share.gemini.google/qkGL1ISlGl7p

---

### 15.12.2026

Date: 15.12.2026 / ~17:00

Tool/model: Google Gemini 4 Neon on High Thinking Effort.

Purpose: Get proper regexes (PyCharm fails to autocomplete them) for:
One to validate a single DNS label
One to catch obviously invalid or unsafe characters in a URL
A string of characters that are safe to leave unencoded in a URI

Prompt summary: I need a few Python constants and regexes for basic URL and domain handling:
...

How it was verified: Tested against valid and invalid URI/hostname cases in the benchmark suite

Link: https://share.gemini.google/zVVjQyjJgCZZ

---

### 17.12.2026

Date: 17.12.2026 / ~22:30

Tool/model: Google Gemini 4 Neon on High Thinking Effort.

Purpose: Get adequate PowerShell scripts to get outputs to evaluate ShadowSniff

Prompt summary: Extract all URLs from the Rust src code (excluding builders and comments), stage2.json artifacts, stage4.json channels, and floss_rust.json strings

Link: https://share.gemini.google/AzjgPDb1648s
