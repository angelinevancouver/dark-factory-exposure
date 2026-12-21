# Factory operating record

## Design and handoffs

Use five independent seats in Band Desktop, the event kickoff kit, a clean result checkout, Python 3.12+, Docker and already authorized runtime access. Put the task-specific specification in Band handoffs, not the reusable mandates. Maintain separately buildable frozen stage snapshots and preserve the original commit history.

| Seat | Owns | Evidence required |
|---|---|---|
| Delivery Manager | Scope, assignment, gates, escalation and acceptance | Task ID, accepted base, next owner, decision and reasons |
| Plan Author | Versioned plan with assumptions, units and done criteria | Plan revision and explicit gaps |
| Plan Reviewer | Independent planning review | Same-version findings and decision |
| Code Author | Implementation and author checks inside Band | Exact SHA, check results and known limits |
| Code Reviewer | Independent implementation review and verdict | Independently checked SHA, evidence, findings and disposition |

**Plan Reviewer Effort — unresolved discrepancy, recorded as-is:** the Plan Reviewer mandate header states Effort `high`, while the seat record states `medium`. Both values are listed here without choosing between them; the mandate header is unchanged and no value is inferred. This discrepancy remains unresolved.

A handoff names its task, scoped artifact, exact revision, evidence, open issue and next owner. Revisions must be reviewed on their own merits; a result does not move from one SHA to another. Use independent work in parallel when it does not contend for the machine; run official harness gates serially. A passing shipped suite is necessary evidence, not an instruction to skip the requirements the suite did not exercise. Keep failures, human input and downtime in the evidence chain.

## Verified checkpoints

This public repository is a snapshot export. The stage SHAs below identify factory-internal revisions recorded in [`room.json`](room.json); they are not commits in this public repository's Git history.

Final state (18 December 2026): the Delivery Manager's final report is out and the board shows **Done 9 / History 75** at the final report. The fresh post-close `room.json` export (15,953 messages) is included in this repository unchanged per the official submission rules, together with the reconciled `usage.json`.

| Stage | Exact tested revision | Archived evidence | Status |
|---|---|---|---|
| 1 | `3e22edff2d0a94e79c81677e0e67051b78684ad7` | `checks/s1-host-1/report.json`; `checks/s1-isolated-1/report.json` | Both claim 1; frozen |
| 2 | `347e869adfdfad32d6a1c1bae9fb996e9f348fee` | `checks/s2-host-1/report.json`; `checks/s2-isolated-1/report.json` | Both claim 2; frozen |
| 3 | `fc11583c06f5c7b5cffa74dc06ecab6a1cd52a5a` | `checks/s3-host-1/report.json`; `checks/s3-isolated-1/report.json`; #20 frozen-base acknowledgment | Both claim 3; frozen |
| 4 (history) | `77f0bdf5000b9505288b9abb8f2fcb142de0b1af` | `checks/s4-01/report.json`, host finished 16:56:53 UTC on 16 Dec | All four stages pass on this SHA only; superseded |
| 4 (history) | `98eb23ef89b7a222c9b188deeeb42e71185c510a` | #25 independent review | Reviewer hold recorded; superseded, never accepted on the earlier pass |
| 4 | `c36b4579a0ee3621bc5fb25ed9876002fe870a10` | R1/R3/R2 independently closed at this SHA; official host gate s4-02 exited 0, Stages 1–4 passed; final report | **Accepted** — Delivery Manager final report 18 Dec, board Done 9 / History 75 |

The review changed the code twice: the first green host check did not end independent review (#25 found a legacy-import defect, hold recorded), and the closing revision was re-verified at its own SHA before acceptance. Packaging did not resolve any review item or run checks on the official project.

## Pause, restart and actual models

- **15 Dec 20:33 Vancouver (16 Dec 03:33 UTC):** Codex quota errors interrupted the room. Exact same-workspace Band Codex turns around this interval show all five seats using `gpt-6.2-astra` at Max, inherited from a global default.
- **15 Dec 22:18 Vancouver:** the owner posted a Claude Code relay instruction. This is evidence of human input/configuration intent, not of successful Claude Code turns. No successful Claude Code usage was verified for this room in the collected records.
- **16 Dec morning:** verified resumed Codex turns on per-seat Sol tiers (judgment seats medium, production seats low; Astra/max/follow-global banned). Implementation handoff, measured host gate, independent review and explicit hold followed in that order.
- **17–18 Dec:** quota window again; owner confirmed Codex quota had recovered early (new cycle), one recovery message resumed the room from the existing board/result with no completed work redone. R1/R3/R2 closed at `c36b4579a0ee3621bc5fb25ed9876002fe870a10`, host gate passed, final report issued 18 Dec with the board at Done 9 / History 75. Human recovery messages stay in the record; autonomy is claimed only for what the transcript shows.
- Dot prepared packaging after the owner's request. Dot did not join, send a message to, impersonate a seat in, or alter the scored room; did not write either formal checkout, submit anything or make a purchase.

## Measured usage versus cost

The `usage.json` in this repository is the final collector rerun over 12 attributable Codex sessions: seven Astra and five Sol, with Sol updated through 2026-12-18 and the local workspace path replaced by `<workspace>`. The collector buckets cumulative counters under the last model per session, not per-turn cost.

Band Desktop displayed **US$22.54 estimated** at the final report (US$22.48 estimated at the earlier packaging checkpoint). Both figures are **estimated, not billing; actual provider spend is unknown**, is not verified and is not claimed. Do not subtract quota waits from end-to-end time or call either figure the final cost.
