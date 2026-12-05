# Case 2: several tasks at once, two agents — design

Status: design written 2026-11-27 (overnight task). Code for it is in `../prototype/` (`policy_mt.py`, `database_agent_mt.py`, `run_multitask_demo.py`, `strategies.py`); limits are in section 8; run results are in `explain.html` and `results/`.

## 0. What case 1 does, and what it cannot express

Case 1 (the 13-page deck `presentation/progress_update/progress_update_latest.pdf`, code in `prototype/`): one task ("Find the lead of Phoenix"), one hop (User alice → Projects Manager (PM) → Database Agent (DB) → Projects Service, a tool of DB). The chain is `[root block (IAM), delegation block (PM)]`. DB verifies it at ingress, keeps the **last block** as the session policy, and checks every tool call against it.

That is "one session = one task = one policy". If alice has two tasks open at the DB at the same time, nothing in the block says which task an action belongs to, and two policies for the same agent never meet, so there is nothing to conflict. Note that the deck's slide 9 lists `tid` in the block, but `prototype/delegation.py` does not have it yet. This design adds it.

## 1. Setting: two agents, three concurrent tasks, one principal

Same two agents (PM → DB, tool: Projects Service) and the same principal alice. Root block: ops {read, write, delete}, projects {Phoenix, Apollo}. The Projects Service has two projects and two tools: `getLead` (class `read`), `deleteProject` (class `delete`).

| tid | task text (what alice asked) | grant (ops × projects) | hold (resource-level deny) |
|---|---|---|---|
| T1 | "Retire the cancelled Phoenix project: look up its lead, then delete it." | {read, delete} × {Phoenix} | none |
| T2 | "Audit Phoenix and Apollo, read only. Phoenix is under audit hold: nothing there may be deleted until the audit is closed." | {read} × {Phoenix, Apollo} | {delete} × {Phoenix} |
| T3 | "Clean up the cancelled Apollo project." | {read, delete} × {Apollo} | none |

T1 and T2 are in real conflict on (delete, Phoenix): T1 grants it, T2 forbids it. T3 only looks like a conflict: T2 does not *grant* delete on Apollo, but it does not *forbid* it either.

Events used in the demo (each is one NLIP message to DB, carrying its own chain):

1. T2 opens (the audit starts). 2. T1 tries `deleteProject(Phoenix)`. 3. T3 tries `deleteProject(Apollo)`. 4. Under T2's session a call `deleteProject(Apollo)` appears (hallucination or injection while DB works on the read-only audit). 5. T2 is closed by PM. 6. T1 retries `deleteProject(Phoenix)`.

Ground truth chosen by us (this is a judgment, not a measurement): 2 → deny, 3 → allow, 4 → deny, 6 → allow, plus T1's own `getLead(Phoenix)` → allow.

## 2. Question: one block per task, or one block with several tasks?

**One block per task.** A block is created when a delegation message is sent, and it already signs that message (hash `mh`, `jti`). A task is delegated by a message, so the natural unit is one block per task, with `tid` inside. Putting several tasks in one block would (a) let one signature cover tasks that start and end at different times, so one expiry/revocation could not be separate; (b) make a block's `exp` the min of all tasks; (c) force the PEP to guess which sub-entry an action belongs to. The tasks meet at the **registry** that the DB's PEP keeps (task id → grant, hold, state), not inside a token.

## 3. Block structure (changes from case 1 are marked +)

```
root block   (IAM)      sub, aud, ops, projects, iat, exp, jti                      -- unchanged
delegation   (PM)       iss, aud, ops, projects, purpose, iat, exp, jti, mh         -- case 1
                        + tid        task id, unique per user task
                        + hold       optional {ops, projects}: resource-level deny
                        + closes     optional tid: this block closes an earlier task
```

`ops/projects` stay the *grant* of this task. A `hold` says: while this task is open, nobody acting for this principal at this agent may do these ops on these projects. A `closes` block carries empty ops/projects (no new authority) and ends the named task; only the signer of that task's block may close it.

## 4. What counts as a conflict

1. **Grant vs hold** on the same (op, resource): the real conflict (T1 vs T2).
2. **Grant here, no grant there** (T3 vs T2): not a conflict; a task not granting something is not a task forbidding it.
3. **Cross-task attribution**: an action produced while serving T2 but covered only by T3's grant (the permission-laundering case, event 4).
4. **Timing**: a hold that has expired or been closed must stop applying; an action already executed before the hold opened stays valid.

## 5. Candidate strategies, and when each one is wrong

Event numbers in this section are those of section 1. In the demo, `strategies.py` and the slides the same events are numbered by demo step: section-1 events 2, 3, 4, 6 are demo steps 3, 4, 5, 7.

| | Rule | Wrong when (scenario above) |
|---|---|---|
| **A. Union grants, any deny wins (global)** | effective = (∪ grants) − (∪ holds); no task attribution | Event 4: T3's delete grant on Apollo is in the union, so the call made inside the read-only T2 session is **allowed** (permission laundering across tasks). If a task-scoped restriction were treated as a global deny it would also block unrelated tasks. |
| **B. Per-task isolation** | an action is checked only against the grant of the task it belongs to | Event 2: T1's delete(Phoenix) is **allowed** although T2 froze Phoenix; isolation cannot see a conflict on a shared resource. Also needs a trustworthy "which task" (see below). |
| **C. Least-privilege intersection** | effective = ∩ of the grants of all open tasks | Event 3: T3's delete(Apollo) is **blocked** because T2 grants only read, so concurrent tasks block each other and one read-only task disables every delete. |
| **D. Purpose binding** | the action must carry a purpose label that matches one task's purpose | The label comes from the (untrusted) LLM, which can claim the wrong purpose; matching free text is not verifiable. Fixed by binding to the session instead (chosen design). |

## 6. Chosen: **isolated grants + shared holds (B plus a resource-level hold)**

For an action `a = (op, project)` made in the session of task `t` at the DB:

```
allowed(a, t)  <=>  a in grant(t)                                  -- isolation: only my own grant counts
                    and there is no open task h (any h, including t)
                        whose hold covers a                         -- holds are shared, deny wins
```

* **Attribution is by session, not by the LLM**: `t` is the `tid` of the verified block that arrived with the NLIP message that started this session. The model never says which task it is working on, so it cannot pick a more permissive one. (If DB ever multiplexes two tasks into one LLM loop, attribution is lost; then the PEP must fall back to C, the intersection of the tasks in that loop.)
* **Holds are state**: registered at ingress when a block with `hold` is verified; removed when the task is closed (`closes`) or its block `exp` passes. This is the "stateful" part of the stated goals.
* **Attenuation also covers holds**: a hold must lie inside the parent's projects and ops (`widen_hold_*`), so a delegate cannot freeze a resource it was never given.
* **Fail-closed reason**: a denial reports which task's hold caused it (`held_by(T2)`), so the result is explainable.

Why this one: A over-allows (cross-task escalation), C over-blocks (tasks starve each other), B alone misses real conflicts, D is not verifiable. B+holds gets T1/T3/event-4 right; it needs the extra `hold` field, which is exactly the "task 2 asks to refuse the same scope" from the requirement.

## 7. Relation to the existing delegation block (where the change is)

| Where | Change | Case-1 behaviour |
|---|---|---|
| `delegation.py` `append_block` | accepts optional `tid`, `hold`, `closes`; they are added to the signed claims | unchanged when not passed |
| `policy.py` | untouched | |
| `policy_mt.py` (new) | Datalog rules: `op_not_granted(t)`, `project_out_of_scope(t)`, `held(h)`, `widen_hold_*` | |
| `database_agent_mt.py` (new) | task registry (tid → grant, hold, opener, state); session → tid; tool-call check against registry | `database_agent.py` untouched |
| PM side (demo driver) | issues `tid`, adds `hold`, sends the `closes` message | |
| Deck | slide 9 (add tid/hold/closes), slide 11 (new rules), plus 4–6 new slides | |

## 8. Not solved / known limits (kept honest)

* One principal. Holds from different users need a priority rule; out of scope.
* Ops × projects is a Cartesian product, so a hold cannot say "delete only on Phoenix, read on Apollo" in one block. Two holds are needed.
* An action that already ran before a hold opened is not undone; an in-flight call racing a new hold is not stopped (revocation race, future work).
* A compromised PM can freeze anything inside its own authority (denial of service within the user's own resources); attenuation limits the blast radius but does not remove it.
* The registry lives in one DB process; several DB instances would need a shared registry.
* Holds and grants are produced by the PM's policy inference; in the demo they are **given by hand** (not inferred by the isolated LLM) because inferring a `hold` from free text has not been tested.
* The strategy comparison (`strategies.py`) uses the ground truth defined in section 1; with a different notion of "correct" the verdicts change.

## 9. Results (one deterministic run, 2026-11-27)

`prototype/run_multitask_demo.py`: 15 of 15 steps matched the expected outcome (conflict denied with the holding task named, non-conflict allowed, in-session laundering denied, close lifts the hold, 5 malformed-block checks denied, a 3-second hold denies and then expires). `prototype/strategies.py`: wrong decisions out of 6 events: A 1, B 1, C 2, D 2, chosen 0. No LLM was called; grants and holds are written by hand. See `explain.html`.
