## This file documents direct LLM usage related to the project. Insignificant code completion suggestions are omitted for brevity

Please note that LLMs were used thoughtfully throughout ts. Recent SOTA models were prioritized in order to reduce the likelihood of hallucinations and improve overall output quality.

The models used where mainly:

- GPT-5.6 Sol

On higher reasoning efforts where applicable.

For reference, Artificial Analysis evaluation compares these models with two popular lower latency models currently available on the market: GPT5.5 Instant + Gemini 3.5 Flash-Lite. 
AA positions the models used in this work perform significantly better across the included intelligence benchmarks:

https://artificialanalysis.ai/models?models=gpt-5-6-sol-medium%2Cgpt-5-6-sol-high%2Cgpt-5-5-instant-06-26%2Cgpt-5-6-sol-xhigh%2Ckimi-k3%2Cgemini-3-5-flash-lite&omniscience=omniscience-index#intelligence-tabs

It is also recommended to review the AA Omniscience Accuracy results, which focus more specifically on factual accuracy and the tendency of models to produce incorrect information:

https://artificialanalysis.ai/evaluations/omniscience?models=gpt-5-6-sol-xhigh%2Cgpt-5-6-sol-high%2Cgpt-5-6-sol-medium%2Ckimi-k3%2Cgemini-3-5-flash-lite%2Cgpt-5-5-instant-06-26&omniscience-accuracy=omniscience-accuracy#omniscience-accuracy-tabs

#### Schema:
Date: <br>
Tool/model: <br>
Purpose: <br>
Prompt summary: <br>
Output used: <br>
How it was verified: <br>
Affected section or commit: <br>
Link: <br>

---
---
---

### 29.07.2026

Date: 29.07.2026 / ~22:00

Tool/model: OpenAI GPT 5.6 Sol Codex on Extra High Thinking Effort.

Purpose: Create a timesaver script, which does not impact the project.

Prompt summary: A singlefile Python Tkinter script with three tabs to automate logbook entry creation, streamline LLM usage logging with specific time-rounding and dropdowns, and calculate document statistics based on detailed academic formatting guidelines.

Output used: documentation_helper.py

How it was verified: Manually running and testing

Link: Codex chats cannot be shared. May export JSON log on request.
