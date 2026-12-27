---
name: reharn-map-review
description: Post-KP1a Maintainer skill for reviewing a Scanner-generated reconstruction_map.md with the human before KP1b approval. Synthesizes the map through 3 mandatory viewpoints: (1) What the map is telling, (2) What the real root causes are, and (3) What the outcome effects are (unfixed risk vs. reconstruction blast radius).
---

# ReHarn Reconstruction Map Review Skill (KP1a -> KP1b Triage)

Run this skill **after** KP1a (`restructure_agent` produces `reconstruction_map.md`) and **before** KP1b (Human `APPROVE` -> `structure_map.md`) or KP1c (`overall_auditor`).

The Maintainer NEVER rubber-stamps `reconstruction_map.md` straight to audit, and NEVER hand-writes replacement code. Instead, the Maintainer reads the map and relevant legacy files and briefs the human through **3 mandatory viewpoints** so the human can refine the cut into the true `structure_map.md`.

## Mandatory 3-Viewpoint Briefing

### Viewpoint 1: What Is This Map Telling? (Structure & Flow)
- Summarize the exact cut ratio (`preserve` vs. `adapt` vs. `reconstruct`).
- Draw the real execution / data-flow relationship across the modules (not a flat file list).
- Explicitly call out what the Scanner **included** AND what high-risk/high-CC files the Scanner **left in `preserve`** (and why).

### Viewpoint 2: What Is the Root of These? (Root Causes vs. Symptoms)
- Collapse file-level findings into **underlying structural/security root causes** (typically 1–3 roots).
- Flag any **mis-cut** by the Scanner:
  - Did it cut a symptom or non-root file (`over-cut`)?
  - Did it leave a real security root inside a large `preserve` file (`under-cut`)?

### Viewpoint 3: What Are the Outcome Effects of These? (Risk vs. Blast Radius)
- **If left unfixed (Real-World Impact)**: What concrete failure or exploit happens to an end user or host system (persistence, RCE, path traversal, DoS, silent corruption)?
- **If cut and reconstructed (Compatibility & Blast Radius)**: What downstream callers, public APIs, or community behaviors could break if we touch each unit, and where is `preserve` or minimal `adapt` safer than full `reconstruct`?

## Output & Handoff
- End with **2–3 concrete refinement decisions** for the human (e.g., drop an unnecessary unit back to `preserve`, extract a tiny `adapt` seam from a large file, or keep the cut as-is).
- Wait for human refinement and explicit approval before promoting `reconstruction_map.md` -> `structure_map.md` (KP1b) and invoking `overall_auditor` (KP1c).
