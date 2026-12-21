# Dark Factory · Exposure

Exposure is an operations dashboard for tracking software dependency and advisory exposures across deployments and prioritizing maintenance under limited capacity. Five Band seats plan, review, implement, test and decide whether each stage is ready to deliver.

[Demo video](https://youtu.be/db30PjijHbA) · [Event page](https://starfieldlabs.ai/ai-hackathons/dark-factory-hackathon)

**Verified final state (18 December 2026):** The Delivery Manager's final report is out; the board shows **Done 9 / History 75**. Stages 1–4 are accepted at these exact full revisions:

- Stage 1: `3e22edff2d0a94e79c81677e0e67051b78684ad7`
- Stage 2: `347e869adfdfad32d6a1c1bae9fb996e9f348fee`
- Stage 3: `fc11583c06f5c7b5cffa74dc06ecab6a1cd52a5a`
- Stage 4: `c36b4579a0ee3621bc5fb25ed9876002fe870a10`

Same-revision host and isolated checks are on record, and the Stage 4 reports at `c36b4579a0ee3621bc5fb25ed9876002fe870a10` pass Stages 1–4. Earlier Stage 4 revisions (`77f0bdf5000b9505288b9abb8f2fcb142de0b1af`, `98eb23ef89b7a222c9b188deeeb42e71185c510a`) are history, not the accepted result: a host pass never transfers between SHAs.

**Cost note:** Band Desktop displayed **US$22.54 estimated** at the final report. This figure is **estimated, not billing; actual provider spend is unknown** and is not claimed.

## Contents

This public repository is a snapshot export. The stage SHAs above identify factory-internal revisions recorded in [`room.json`](room.json); they are not commits in this public repository's Git history.

Public tree:

- `FACTORY.md`: five-seat workflow, check evidence, interruption, recovery and costs.
- `mandates/*.md`: five authentic owner-instruction bodies with verified runtime headers.
- `stage-1/` … `stage-4/`: each stage independently buildable (Dockerfile + RUN.md + source).

- `room.json`: the fresh post-close Band room transcript export (15,953 messages, exported 2026-12-18), included unchanged per the official submission rules. It supersedes the Dec 16 snapshot, which did not cover the final report.
- `usage.json`: final collector rerun over the 12 matched formal seat sessions (seven Astra, five Sol; Sol updated through 2026-12-18), with the local workspace path replaced by `<workspace>`.

## How to inspect

Read FACTORY and the five mandates. Trace each review and change through the room handoffs and exact Git SHAs. Build each stage independently following its own RUN.md and Dockerfile; stage-1 builds and serves in a clean container. Keep the stage history intact rather than rebasing, amending or squashing it.

Team: Angeline Z Studio. Submission deadline: **2026-12-22 17:00 UTC**. Final state: final report out, board Done 9 / History 75 at the final report.
