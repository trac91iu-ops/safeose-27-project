# Verifiable Multi-Agent Delegation Policy Enforcement at the NLIP Level

Prototype for the NDSS SafeOSE '27 AI Security Hackathon, **Track 6** (access control and cross-agent privilege delegation).

Authors: Yichen Liu (University of Illinois Urbana-Champaign).

> **AI-use disclosure.** Parts of the code and of the accompanying report were produced with AI assistance (Claude); the authors reviewed the material and are responsible for its content.

## Problem and design

When LLM agents delegate work to each other, the user's bearer token is typically passed unchanged along every hop, so an agent that hallucinates or is prompt-injected acts with the user's full authority. Here a user, alice, asks a **Projects Manager (PM)** agent for the lead of project Phoenix; the PM delegates to a **Database Agent (DB)**, which calls a **Projects Service**. Our design moves authority into the message: each NLIP message carries, in its auth submessage, a **chain of signed blocks that may only narrow**, one block per task, bound to the message by its hash. Each block states the task's grant as (operation, resource) pairs and optional **holds** that forbid an effect to every task of the user while the holding task is open (or until it has done a declared effect). A **policy enforcement point (PEP)** at the receiving agent checks every message and every tool call outside the LLM, keeps a **task registry** of the user's concurrent tasks, and decides with **one Datalog program** that an offline checker also runs. The design follows three principles: **Enforceable** (checks at NLIP and tool-call hooks, outside the LLM), **Verifiable** (one rules file shared by the running agent and the offline model), and **Stateful** (the registry pins each open task's policy and makes holds visible to every decision). We study it along two dimensions — concurrent tasks (1 or N) and resources per task (1 or M) — giving four scenarios: **1×1, N×1, 1×M, N×M**.

## Architecture

```
                    ┌──────────────────────────────┐
                    │ IAM: signs the root block    │  alice's ops × typed resources
                    │ iam.py, auth/                │  (after login + private_key_jwt)
                    └──────────────┬───────────────┘
                                   ▼
┌────────┐ task  ┌──────────────────────────────┐  NLIP msg + chain  ┌──────────────────────────────┐ tool ┌──────────────┐
│ alice  │──────▶│ A: Projects Manager (PM)     │───────────────────▶│ B: Database Agent (DB)       │─────▶│ Projects     │
└────────┘       │ (user-ingress) (nlip-egress) │                    │ (http-/nlip-ingress)         │      │ Service      │
                 └──────────────────────────────┘                    │ (tool-call)                  │      └──────────────┘
                 chain = [root (IAM), block_t (PM)]                  │ task registry: tid → grant   │
                 one block per task message; signs msg hash          │ pairs, holds(+until), opener,│
                                                                     │ exp, state; done; seen jti   │
                                                                     └──────────────────────────────┘
```

- **IAM** (`prototype/iam.py`, `prototype/auth/`): authenticates alice (ID token) and the PM (`private_key_jwt`), then signs the **root block** — alice's standing permissions, `iat`, `exp`, `jti`.
- **PM** (`prototype/projects_manager.py`): receives the task, checks that what it delegates narrows its own authority, and appends a block signed with its Ed25519 key. In the 2×2 run, `prototype/run_2x2.py` plays the PM.
- **DB** (`prototype/database_agent_2x2.py`): NLIP server holding the **task registry**; its PEP decides admission and every tool call with `multi_task/rules_2x2.lp`.
- **Projects Service** (`prototype/projects_service.py`): fake NLIP backend; projects and employees in memory; six tools.
- **PEP** (`prototype/pep.py`), five hooks; the first deny wins; every decision is logged as JSON:

| hook | where | checks |
|---|---|---|
| `user-ingress` | PM | the user's task and its policy enter the PM |
| `nlip-egress` | PM | the delegated policy narrows the PM's own before sending (`widen_op`, `widen_project`) |
| `http-ingress` | DB | HTTP-level checks (method, URL, headers); no checks installed in the 2×2 |
| `nlip-ingress` | DB | `verify_chain` + Datalog ingress rules + registry transition (open / continue / close) |
| `tool-call` | DB | Datalog tool rules before every tool call; the call runs under the registry lock |

**Workflow of one task message.** (1) alice logs in; the IAM issues the root block to the PM. (2) Her task enters the PM at user-ingress with its policy. (3) At nlip-egress the PM appends a delegation block signed with its key and bound to the message by `mh`. (4) At the DB, nlip-ingress verifies the chain, runs the Datalog ingress rules, and registers or continues the task; the session is bound to the block's `tid`, so the LLM never names the task it works on. (5) Before every tool call, tool-call runs the Datalog tool rules against the registry.

## Install

Python 3.11. `clingo` ships as a wheel (no system solver needed). Everything runs on 127.0.0.1 and starts and stops its own services.

```bash
# with uv
uv venv --python 3.11 .venv
uv pip install --python .venv/bin/python -r requirements.txt

# or with venv + pip
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

`requirements.txt` pins `nlip-sdk==0.1.3`, `nlip-server==0.1.3`, `fastapi`, `uvicorn`, `httpx`, `clingo`, `cryptography`, `PyJWT`. No LLM library is needed for the results below.

## Quick reproduction (no key, no LLM)

```bash
cd prototype
../.venv/bin/python run_2x2.py --regress
```

Expected end of output (exit code 0):

```
TOTAL: 45/45   llm_calls=0   rules sha256 4afc260b0a39cb05
regress: case2 demo 15/15 (rows equal previous run: True) | run_demo s1 OK, s2 EXECUTED (no security yet) | case1 det 6/6 | pep skeleton exit 0 | done contract exit 0 | strategies chosen wrong 0 | auth.demo 8/8 | formal_check 45/45, mutants 12/12
unchanged: changed files ['delegation.py', 'iam.py', 'projects_service.py'], only additive: True; 6 result/log files restored
regress_ok: True
```

- The four cells alone (`run_2x2.py` without `--regress`) take about 11 s on a laptop; `--regress` adds the earlier case-1/2 checks. `--cells 1xM` runs one cell.
- 45 steps: 1×1 12, N×1 10, 1×M 10, N×M 13; 21 allowed and 24 denied. A step is ok only if the decision, the PEP's deny reason, the **exact** set of Datalog atoms derived by the running agent, and the offline model all match the expected outcome.
- `run_2x2.py` overwrites `multi_task/results/run_2x2.json` and writes logs to `prototype/logs/` (git-ignored). With `--regress`, the other result/log files the sub-scripts overwrite are backed up to a temporary directory and restored.
- Ed25519 keys for the demo principals are generated on first use into `prototype/.keys/` (git-ignored). Nothing secret ships with the repository.

The offline model alone (clingo only, no services):

```bash
cd multi_task
../.venv/bin/python formal_check.py             # TOTAL: 45/45
../.venv/bin/python formal_check.py --mutants   # 12/12 one-rule mutants killed
```

Note: `formal_check.py` rewrites `multi_task/spec_2x2.json` (from its own step tables) and `multi_task/results/formal_check.json`.

## Optional: the single-task demo with an LLM

`prototype/run_secure_demo.py` runs eight single-task scenarios (S1 benign, S2 indirect prompt injection, S3 scripted hallucination, S4 injected PM, S5 tampered message, S6 replay, S7 forged block, S8 no token) with **GLM-5.3** served through UIUC Lumen (OpenAI-compatible, via LiteLLM): at the PM it infers the task policy from alice's request (isolated call), and at the DB it is the planner. It needs:

```bash
.venv/bin/pip install -r requirements-llm.txt   # adds litellm
```

and these environment variables (values are not part of this repository):

| variable | meaning |
|---|---|
| `LUMEN_API_KEY` | API key for the endpoint (alternatively a file `prototype/.secrets/lumen_key`, git-ignored) |
| `LLM_API_BASE` | OpenAI-compatible base URL (optional; `prototype/llm.py` has a default) |
| `LLM_MODEL` | model id (optional; default `glm-5.3`) |

Then `cd prototype && ../.venv/bin/python run_secure_demo.py`. The PEP log of the run reported in the paper is in `multi_task/results/single_task_llm/` (tokens redacted). `run_llm_demo.py` and `inference_mt.py` also call the LLM. None of this is needed for the 2×2: `run_2x2.py` imports no LLM code, and `run_case1_det.py` replays the LLM-independent case-1 scenarios deterministically.

## Properties, violations, hooks and atoms

Four security properties: **P1 Authenticity** (a message is admitted only if signed by registered keys, unmodified, unexpired and fresh), **P2 Least privilege** (every effect of every tool call is in the current task's grant, and an ended task can no longer act), **P3 Attenuation** (authority only narrows; an open task's policy cannot be re-scoped), **P4 Isolation** (another task's grant never helps a call; holds of other tasks are respected). A message or call is denied iff the rules derive an atom.

| violation | property | checked at (hook) | Datalog atom |
|---|---|---|---|
| forged or altered message | P1 | DB nlip-ingress | `bad_signature`, `hash_mismatch` (also `no_token`) |
| replayed or expired message | P1 | DB nlip-ingress | `replay`, `block_expired` |
| ungranted operation | P2 | DB tool-call | `not_granted` (also `unknown_tool`) |
| ungranted resource | P2 | DB tool-call | `not_granted` |
| ended task | P2 | DB nlip-ingress | `tid_ended` |
| widened block | P3 | DB nlip-ingress | `widen_grant` (also `widen_hold`, `until_not_granted`) |
| re-scoped open task | P3 | DB nlip-ingress | `policy_mismatch` |
| borrowed grant | P4 | DB tool-call | `not_granted` |
| violated hold | P4 | DB tool-call | `held` |

`not_granted` is a single rule — every effect of the call's footprint must be in the grant of the **session's own** task — so it covers an ungranted operation, an ungranted resource of a multi-resource call, and a borrowed grant. The PM additionally checks narrowing at nlip-egress before sending (`widen_op`, `widen_project`); the DB does not rely on it and re-checks at ingress. The rules also contain `no_tid`, `close_unknown`, `close_not_opener`, `missing_arg` and `task_not_open`, which no step of the 45 derives.

The rules with comments: `multi_task/rules_2x2.lp`; the full specification: `multi_task/FORMAL_2x2.md`. Every task's policy and the expected outcome of all 45 steps: `multi_task/spec_2x2.json`; what the running agent did at each step (hook, reply, atoms): `multi_task/results/run_2x2.json`.

## Repository layout

| path | contents |
|---|---|
| `prototype/` | The implementation. 2×2: `run_2x2.py` (runner/scorer), `database_agent_2x2.py`, `policy_2x2.py`, `test_2x2_done.py`. Shared: `iam.py`, `keys.py`, `delegation.py`, `pep.py`, `common.py`, `projects_manager.py`, `projects_service.py`. Earlier stages: case 1 (one task, one hop: `database_agent.py`, `policy.py`, `run_demo.py`, `run_case1_det.py`, `run_secure_demo.py`, `run_llm_demo.py`, `llm.py`) and case 2 (several tasks at one agent: `database_agent_mt.py`, `policy_mt.py`, `run_multitask_demo.py`, `strategies.py`, `inference_mt.py`). `prototype/README.md` describes the single-task (case 1) design and files. |
| `prototype/auth/` | Authentication, kept apart from authorization: user login, `private_key_jwt` for agents, token endpoint, demo A1–A8. `auth/nlip-iam/` is a vendored Apache-2.0 copy of upstream nlip-iam with our changes (see its `CHANGES_FROM_UPSTREAM.md`). |
| `multi_task/` | 2×2 specification and rules: `FORMAL_2x2.md`, `rules_2x2.lp`, `spec_2x2.json`, `formal_check.py`, `README_2x2.md`. Case 2: `DESIGN.md`, `explain.html`. |
| `multi_task/results/` | JSON outputs: `run_2x2.json` (the 45 steps), `formal_check.json`, `case12_baseline.json`, case-2 results, the LLM inference experiment (`INFERENCE_README.md`, `inference_full.json`), the single-task GLM-5.3 run (`single_task_llm/`) |
| `requirements.txt`, `requirements-llm.txt` | Core dependencies; optional LLM dependency. |

## Limitations

- **Scripted planner in the 2×2.** The DB's behaviour in the 45 steps, including the "hallucinated" delete, is a scripted call standing in for an LLM. The run shows that the enforcement behaves as designed on chosen events, not how often a real LLM misbehaves.
- **Hand-written policies.** Every grant, hold and `until` in the 2×2 is written by hand in `spec_2x2.json`. The expected outcomes are our own judgment and the steps were chosen by us, so 45/45 shows that the implementation agrees with our specification and offline model, not that the specification is right in general.
- **Serial runs.** One message at a time, one deterministic run; no repeated trials, no latency or load measurement.
- **No TOCTOU stress test.** The 2×2 agent holds the registry lock from the tool-call decision until the service has answered and the effect is recorded, which closes the check/execute window in that agent by construction, but this was not tested under concurrent requests, and the service does no fencing. The case-2 agent (`database_agent_mt.py`) still has that window (`multi_task/DESIGN.md` §8).
- Footprints come from call arguments only (a trusted per-tool annotation); data-dependent effects are not seen. Dependencies (`until`) are declared, not inferred. There is no mechanized proof.
- Single principal; one DB process holds the registry in memory; a compromised host or PEP is out of scope (the LLM is untrusted, the runtime is trusted). No immediate revocation: a block stays valid until its `exp` unless its opener sends a `closes` block.
- `auth/nlip-iam/` is only partly integrated (client-assertion verification in its Django validator is not implemented); the demos use `auth/user_auth.py` and `auth/client_auth.py`. Starting its Django server needs a locally created `oidc.key` and database (not shipped) and your own `DJANGO_SECRET_KEY`; the fallback in `settings.py` is a dev-only placeholder.
- `multi_task/results/run_2x2.json` records the temporary backup directory of the machine it was produced on (`backup_dir`); nothing uses it.

## Third-party code

`prototype/auth/nlip-iam/` is derived from https://github.com/nlip-project/nlip-iam (Apache-2.0, commit `7b9fa9c`); its `LICENSE` is kept and our changes are listed in `CHANGES_FROM_UPSTREAM.md`. The users `alice`/`bob` and their passwords in `auth/user_auth.py` and the vendored `create_std_users.py` are throw-away test fixtures. Dependencies are installed from PyPI.

## License

Apache License 2.0 (see `LICENSE`); Copyright Yichen Liu. The vendored `prototype/auth/nlip-iam/` keeps its own upstream Apache-2.0 `LICENSE`.
