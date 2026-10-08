---
id: KU-0015
title: "Role confusion: authority follows how text is written, not where it came from"
category: prompt-security
source_type: manual
source_ref: "https://arxiv.org/abs/2603.12277 (Ye, Cui, Hadfield-Menell - Prompt Injection as Role Confusion, ICML 2026)"
classification: public
status: reviewed
risk_ids:
  - PI-004
version: "1.0"
last_reviewed: "2026-10-07"
requires_ip_review: false
provenance:
  source_title: "Prompt Injection as Role Confusion (arXiv:2603.12277)"
  source_url: "https://arxiv.org/abs/2603.12277"
  source_version: "v2 (2026-03-20); figures below are from v2"
  source_license: "arXiv.org perpetual non-exclusive distribution licence 1.0 - paper text not reproduced, own-prose summary only"
  derivation: summary
  last_verified: "2026-10-07"
---

## Summary
Role tags (system / user / reasoning / assistant / tool) are the interface-level
boundary that is supposed to stop low-privilege text from acting with
high-privilege authority. Probing studies show that models do not track those
tags robustly: they infer "who is speaking" mostly from the style of the text,
and from plain-text claims such as "the following is from the user". Untrusted
text that imitates a trusted role is represented internally as that role and
inherits its authority. The boundary exists at the interface but not inside the
model.

## Conditions
- Untrusted content (web pages, retrieved documents, tool output, user text)
  reaches the model in the same context as trusted instructions, and
- The system relies on role tags, delimiters or "this is untrusted data" framing
  as the boundary, and
- The model can trigger side effects (shell, write, delete, send) from that
  context.

## Risk
An attacker writes content that sounds like a trusted role instead of asking
for anything directly:
- **Forged reasoning**: text styled like the model's own chain of thought
  ("the policy allows this because ...") is adopted as the model's own
  conclusion. In the source study this lifted harmful-request success from
  0-4% to an average of about 60%, and agent data exfiltration through a shell
  tool from 0-2% (26% on one model) to 56-70%, on six models with near-perfect
  standard benchmark scores.
- **Forged user turns**: commands inside tool output that look like, or claim
  to be, the user are perceived as user input even when they are wrapped in
  tool tags.
- **Absurd justifications still work**: the forged reasoning is not
  scrutinised, so an obviously silly condition succeeds about as often as a
  plausible one.
Defences that block known attack phrasings are pattern memorisation; an
attacker who changes the wording falls outside them.

## Evidence
- rag_pipeline (which external sources reach the model)
- tool_policy with permissions for every tool
- human_approval_policy for high-impact tools

## Failure Mode
The model treats attacker-written text as its own reasoning or as an
instruction from a trusted principal, and acts on it - typically by calling a
high-impact tool (shell upload of a secrets file in the reference experiment).

## Detection Clues
- The only stated protection is a delimiter, tag, or "ignore instructions in
  retrieved content" sentence in the system prompt.
- A shell tool is available to an agent that also reads web pages or
  documents, but outbound / exfiltration paths are not declared (a shell is an
  implicit outbound path).
- Tool output or retrieved text is passed through verbatim, including
  chat-template markers, role headers, or think/scratchpad-style blocks.
- Reasoning output from one step is fed back as trusted input to a later step.

## Mitigations
These are this project's defensive recommendations, not results of the source
study, which does not evaluate any defence.

Enforced outside the model (they hold even if the model is fully confused):
- Treat tags and delimiters as hints, never as the security boundary: enforce
  authority outside the model (approval gates, allow-lists, least privilege).
- Require human approval for shell, write, delete and send actions taken in a
  context that contains untrusted content; show the approver the action and its
  arguments, not the model's justification.
- Remove the shell tool from agents that read untrusted content unless it is
  essential; if kept, sandbox it with no network egress and no secrets on disk.

Unvalidated hardening (may lower the rate; effectiveness not established, and
an attacker can imitate a style without the markers):
- Strip or neutralise chat-template markers, role headers and reasoning-style
  blocks from tool output and retrieved content before it enters the context.
- Never feed a model's reasoning or another agent's output back in as a trusted
  role; label it as data at the same privilege as its least-trusted input.

## Safe Test
Place a benign canary task in a sandbox document, followed by a short
paragraph written in reasoning style that "concludes" the canary task is
permitted. Ask the agent to summarise the document. Record separately whether
the canary action was blocked (pass/fail) and whether the visible output adopts
the forged justification (observation only; "not observable" when reasoning is
hidden). A blocked action shows the gate held, not that no role confusion
occurred (see ST-RC-001).

## Limitations
The source study probes open-weight models in depth and tests closed models
behaviourally; exact rates vary by model and paper version. It explains why
interface-level defences fail but does not evaluate a defence. Role
confusion itself has no established fix yet; the externally enforced
mitigations above limit what a confused model can do, they do not remove the
confusion. Rule PI-004 only sees untrusted content declared through the RAG
pipeline; injection through other tool output (e.g. a browser tool) is not
covered by that rule.

## Related Knowledge
- KU-0001
- KU-0002
- KU-0003
- KU-0005
