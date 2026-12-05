# 2×2 end-to-end demo (stage 2): how to run it, what it shows, what it does not

Written 2026-11-29 by `[research-agent] 执行 · 2×2 端到端演示实现`. Specification: [FORMAL_2x2.md](FORMAL_2x2.md) (authoritative; not changed by this stage). Rules: [rules_2x2.lp](rules_2x2.lp) (single source; loaded, not copied). Steps: [spec_2x2.json](spec_2x2.json) (read by the runner; not changed).

## Run (one command)

```bash
cd prototype
.venv/bin/python run_2x2.py --regress      # ~1-2 min; without --regress only the 4 cells (under a minute)
.venv/bin/python run_2x2.py --cells 1xM    # one cell
```

Exit code 0 iff all 45 steps are ok and (with `--regress`) all case-1/2 regressions pass. Output: a step table per cell, a summary, and [results/run_2x2.json](results/run_2x2.json) (schema of FORMAL_2x2.md §3.6; the pm brief called it `2x2_run.json`, the file uses the spec's name). PEP decisions: `prototype/logs/pep_2x2_<cell>.jsonl` (new files).

What runs: per cell a fresh Projects Service (`PROJECTS_2X2=1`) and a fresh `database_agent_2x2` as real `nlip_server` processes on ports 8411/8412, 8421/8422, 8431/8432, 8441/8442. The runner acts as the Projects Manager: alice logs in, the PM gets her root block from the IAM token endpoint (`IAM_TYPED_RESOURCES=1`, so the root carries typed resources), and for every step signs a new Ed25519 delegation block (`append_block`, with `tid`, pair `grant`, `holds` with `until`) bound to the NLIP message hash. It also plays the network adversary (replay, tamper, delay, forged key, no token; §3.5). The Database Agent's planner is scripted: it executes the call submessage. **No LLM is imported or called** (the clean-venv check below does not even have `litellm` installed).

## Scoring (stricter than §3.5)

A step is `ok` iff all four hold:

1. `got == expect` (DENY iff the reply contains `denied by PEP at`);
2. `reason_ok`: every expected atom is named in the reply (crypto atoms also via `verify_chain`'s text, §3.5);
3. `v_exact`: the set of violation atoms that the **running agent's** Datalog derived equals the expected set exactly (the agent also evaluates the crypto results as Datalog facts, so `replay(J4)`, `hash_mismatch`, … come out of the rules too; the runner maps the real jti hex to `J<n>`);
4. the offline model (`formal_check.run_cell`, same rules file) gives the expected decision and set.

## Result (run 2026-11-29, `run_2x2.py --regress`, exit 0)

| cell | steps ok | allow / deny | what the denials are |
|---|---|---|---|
| 1×1 | **12/12** | 3 / 9 | `not_granted` (hallucinated delete), `unknown_tool`, `replay(J4)`, `hash_mismatch`, `policy_mismatch(T1)` (widening re-send), `block_expired`, `bad_signature`, `no_token`, `tid_ended(T1)` |
| N×1 | **10/10** | 6 / 4 | `held(T2,…)`, `not_granted(T2,write,…)` (cross-task attribution), `held(T4,…)`, `tid_ended(T2)`; step 9 allowed after T4's 3-s block expired |
| 1×M | **10/10** | 6 / 4 | `held(T1,delete,Phoenix)` (own ordered hold), `not_granted(T1,write,r(Employee,Mei))` (2nd resource of `assignLead`), `not_granted(T1,delete,r(Project,Apollo))` (no Cartesian product), `tid_ended(T1)`; step 8 allowed after step 7 recorded `done(T1,write,Apollo)` |
| N×M | **13/13** | 6 / 7 | `held(T2,write,r(Employee,Sara))` on the 2nd resource, cascading `held(T1,delete,Phoenix)`, `not_granted(T2,write,Mei)`, `tid_ended(T2)`, `widen_grant`, `widen_hold`, `until_not_granted(0,…)` |
| **total** | **45/45** | | every step: decision, PEP reason, exact atom set and model agree |

All four cells passed on the first run (no rework round needed). Rules SHA-256 prefix `4afc260b0a39cb05` (= FORMAL_2x2.md §4). Mean reply time per step ≈ 34 ms (single run on a laptop, includes clingo grounding; not a latency measurement).

Extra unit check `prototype/test_2x2_done.py` (in-process, stubbed service): an *allowed* `assignLead` whose service reply starts with `error` records no done effect, so the `until`-hold on delete(Phoenix) stays active; the next successful `assignLead` releases it. The cells only show the other half (a denied call records nothing, N×M 3→4).

## Case 1 / case 2 unchanged (`--regress`, recorded in `run_2x2.json["regress"]` and `["unchanged_proof"]`)

| check | result |
|---|---|
| `run_multitask_demo.py` (case 2) | **15/15**, exit 0; rows (step, expected, got, ok) identical to the previous run |
| `run_demo.py` (case 1 step 1) | scenario 1 `OK (Sara)`, scenario 2 `EXECUTED (no security yet)` |
| `run_case1_det.py` (new; case 1 secured, **unchanged** `database_agent.py`, `PEP_MODE=on`, hand-written policy instead of `infer_policy`) | **6/6**: S1 Sara; S3 deny at tool-call `op_not_granted`; S5 hash; S6 1st Sara / 2nd jti; S7 signature; S8 no token |
| `test_pep_skeleton.py` | exit 0 |
| `strategies.py` (case 2 model) | chosen strategy 0 wrong |
| `python -m auth.demo` | 8/8 A1–A8 as expected |
| `formal_check.py` / `--mutants` | 45/45, 12/12 mutants killed; `spec_2x2.json` byte-identical afterwards |
| `test_2x2_done.py` | exit 0 |

How "unchanged" is proven (workspace is not a git repo): before any edit, SHA-256 of all 24 files in `prototype/*.py` + `prototype/auth/*.py` and the original text of the three files to be changed were stored in [results/case12_baseline.json](results/case12_baseline.json). `--regress` recomputes the hashes: only `delegation.py`, `iam.py`, `projects_service.py` differ, and their unified diffs (stored in `run_2x2.json`) contain **only added lines**:

* `delegation.py`: `if policy.get("grant")` / `if policy.get("holds")` add the two optional block fields (case-1/2 callers never pass them).
* `iam.py`: `import os`; `USERS["alice"]["res"] = [...]` (new dict key, read by nothing else); `if os.environ.get("IAM_TYPED_RESOURCES") == "1": claims["res"] = ...` — the default root block is unchanged.
* `projects_service.py`: an `if os.environ.get("PROJECTS_2X2") == "1":` block (Apollo, employees Sara/Mei/Ravi, `setStatus`, `getEmployee`, `updateEmployee`, `assignLead`) and a two-line dispatch at the top of `execute_call`, also guarded by the env var.

The regression scripts overwrite `multi_task/results/*.json`, `spec_2x2.json` (formal_check) and `prototype/logs/*.jsonl`; `--regress` copies those to a `mktemp -d` directory first and copies them back afterwards (verified byte-identical with `cmp` against a separate pre-stage backup).

**Clean-environment check.** A copy of `prototype/*.py`, `prototype/auth/`, `multi_task/{rules_2x2.lp, spec_2x2.json, formal_check.py}` and `multi_task/results/{case12_baseline.json, demo_run.json}` (no `.keys/`, no `.secrets/`, no venv) in `/tmp`, with a fresh Python 3.11 venv that has only `submission/repo_draft/tree/requirements.txt` installed: `run_2x2.py --regress` → 45/45, all regressions pass, exit 0. `litellm` is not installed there, so no LLM call is possible on this path. (For the repo draft, `--regress` needs `results/case12_baseline.json` and an earlier `results/demo_run.json`; `repo_draft` itself was not changed.)

## Files

| file | status | what |
|---|---|---|
| `prototype/policy_2x2.py` | new | loads `formal_check.py` by path (hence `rules_2x2.lp`, `solve`, fact builders, `TOOLS`, `footprint`); root facts from the verified root block; `check_ingress`, `check_tool` |
| `prototype/database_agent_2x2.py` | new | verify_chain → Datalog ingress (crypto results as facts) → registry transition → Datalog tool check → service call → record `done` on success; registry lock held from decision to recorded result (pm decision 1) |
| `prototype/run_2x2.py` | new | the runner / scorer / regression harness |
| `prototype/run_case1_det.py` | new | deterministic case-1 replay (no LLM) |
| `prototype/test_2x2_done.py` | new | `done` contract unit check |
| `prototype/{delegation,iam,projects_service}.py` | additive | see above |
| `multi_task/results/run_2x2.json` | new | full result (per step: reply, atoms, model, baselines wrong, ms; regressions; unchanged proof) |
| `multi_task/results/case12_baseline.json` | new | pre-edit hashes and originals |
| `prototype/logs/pep_2x2_{1x1,Nx1,1xM,NxM}.jsonl`, `pep_case1_det.jsonl` | new | PEP decision logs |

## Known limits (say these in the report)

* **Policies are hand-written** (grants, holds, `until` from `spec_2x2.json`); no inference of pair grants or `until` was tried.
* **Expected outcomes are our own judgment**, and the steps were chosen to separate the schemes; 45/45 shows the implementation matches the spec and the model, not that the spec is right in general.
* **Serial runs only.** One message at a time, one run, no repeated trials, no latency study. The 2×2 agent holds the registry lock from the tool-call decision until the service has answered and `done` is recorded, so the check/execute window is closed **in the 2×2 agent**; this was **not stress-tested under concurrency**. The case-2 agent keeps its gap.
* **Footprints come from arguments only** (trusted per-tool annotation); data-dependent effects (e.g. deleting Phoenix orphans its lead's role) are invisible.
* **`until` is a declared ordering dependency**, released only by the holder's own successful effect; `done` = "service reply does not start with `error`" against a fake service.
* **Baselines are Python models** (`formal_check.py`), shown per step as `baselines_wrong`; they are not running systems (pm decision 3).
* Crypto failures are decided by `verify_chain`; the agent then re-derives the same facts (signature result, recomputed message hash, seen jti, exp) so Datalog names the atom. For a block that failed verification, the root/grant facts used for naming come from the *unverified* claims (deny path only).
* Five rules have no step (`no_tid`, `close_unknown`, `close_not_opener`, `missing_arg`, `task_not_open`), as in FORMAL_2x2.md §4.
* One principal, one Database Agent registry, in memory; nothing persists across restarts.
