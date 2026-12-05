# 2×2 formalization and specification: {1 task, N tasks} × {1 resource, M resources}

Written 2026-11-29 by the executor thread `[research-agent] 执行 · 2×2 形式化与规格` (stage 1 of 3: formalize and specify; stage 2 implements the four end-to-end demos, stage 3 rewrites the report). Two agents only: **A = Projects Manager (PM, delegator)**, **B = Database Agent (DB, delegatee)**; B's tool is the **Projects Service**. One principal (alice).

Files written by this stage (all new; no existing file was changed):

| File | What |
|---|---|
| `multi_task/FORMAL_2x2.md` | this document |
| `multi_task/rules_2x2.lp` | the Datalog rules (clingo syntax). **Single source of truth**: the checker loads it, and the implementation must load the same file |
| `multi_task/formal_check.py` | offline check: runs the rules over the 4 step tables and compares with the expected outcomes; also evaluates 8 naive baselines (Python models) and 12 rule mutants. clingo only, no services, no LLM |
| `multi_task/spec_2x2.json` | the step tables of §3 as data (written by `formal_check.py`); the stage-2 runner reads this file instead of re-typing the steps |
| `multi_task/results/formal_check.json` | per-step decisions of the rules and of the baselines |

**Status in one paragraph.** The model below generalizes case 1 and case 2 instead of adding special cases: resources are typed objects, a grant is a relation of (op, resource) pairs, every tool call has a footprint of (op, resource) effects that must *all* be granted and *none* held, and a hold may carry an `until` effect after which it is released. The registry decisions that case 2 made in Python (task closed, policy mismatch, close by non-opener) are now Datalog rules too. `formal_check.py` agrees with the specification on **45/45 steps** (decision *and* exact set of violation atoms), and each of **12 rule mutants** changes at least one step. That shows the rules and the tables are consistent with each other and that every rule is exercised. It is **not** a proof of any property, it does not run the services, and the expected outcomes are our own judgment.

---

## 0. What "multi-resource" means here

A task touches several resource *objects*, possibly of different types (`Project:Phoenix`, `Project:Apollo`, `Employee:Sara`, `Employee:Mei`). Three things change when there is more than one resource, and the cells are built so that each shows up in a concrete call:

1. **Per-resource ops (no Cartesian product).** "Delete Phoenix, write Apollo" is the set {(delete, Phoenix), (write, Apollo)}. The case-1/2 block encodes ops × projects, which would also grant (delete, Apollo) and (write, Phoenix). → cell 1×M step 4.
2. **One call, several resources.** `assignLead(project, employee)` writes the project *and* the employee record. Each effect needs its own authorization; checking only the first argument (what the case-1/2 rules do with `args.project`) misses the second. → 1×M step 3, N×M step 3.
3. **Dependencies between resources.** The precondition of an op on one resource can depend on another resource: Phoenix may only be deleted after its lead has been re-homed on Apollo (otherwise the information "who led Phoenix" is gone before it was used). We express such a *declared* dependency as a hold with `until`: "hold delete(Phoenix) until this task has written Apollo". → 1×M steps 2, 7, 8; with several tasks it cascades: a hold of another task on Sara blocks the re-homing, which keeps Phoenix alive (N×M steps 3–4).

Dependencies are **declared** by the delegator, not inferred from data. Effects that depend on data (for instance, which employee is Phoenix's lead) are not part of a footprint (§5).

---

## 1. Formal model

### 1.1 Entities

| Symbol | Meaning | In the prototype |
|---|---|---|
| $U$ | principal (the user) | `alice` |
| $A$, $B$ | delegator, delegatee | `projects_manager`, `database_agent` |
| $\mathcal{T}y$ | resource types | `Project`, `Employee` |
| $\mathcal{R}$ | resources: typed objects $r = (ty, name)$, written `Type:Name`; Datalog term `r("Type","Name")` | `Project:Phoenix`, `Project:Apollo`, `Employee:Sara`, `Employee:Mei`, `Employee:Ravi` |
| $\mathcal{O}$ | op classes | `read`, `write`, `delete` |
| $E = \mathcal{O}\times\mathcal{R}$ | effects (op, resource) | |
| $F$ | tools; each $f$ has a **trusted annotation** $\mathrm{ann}(f) = [(k_i, ty_i, o_i)]$ (argument key, resource type, op), declared by the tool owner and loaded by the PEP, never by the LLM | `TOOLS` in `formal_check.py` |
| $\mathrm{fp}(c)$ | footprint of a call $c = f(args)$: $\{(o_i, (ty_i, args[k_i]))\}$ | e.g. `assignLead(Apollo, Sara)` → {(write, Project:Apollo), (write, Employee:Sara)} |

Tools (the four new ones are added behind an env switch, §3.6):

| tool | footprint | exists today |
|---|---|---|
| `getLead(project)` | (read, Project:p) | yes |
| `deleteProject(project)` | (delete, Project:p) | yes |
| `setStatus(project, status)` | (write, Project:p) | new |
| `getEmployee(employee)` | (read, Employee:e) | new |
| `updateEmployee(employee, title)` | (write, Employee:e) | new |
| `assignLead(project, employee)` | (write, Project:p), (write, Employee:e) | new |

### 1.2 Grants, holds, tasks

* **Root authority** $G_{root} = ops_{root} \times res_{root}$ (the user's standing permissions; the root block stays a Cartesian product).
* **Task** $t$ = (tid, text, grant $G_t \subseteq E$, holds $H_t$, opener, exp, state). $G_t$ is a **relation**, not a product.
* **Hold** $h = (k, e, u)$: index $k$, held effect $e \in E$, optional release effect $u \in E$. While $t$ is open, $h$ forbids effect $e$ to **every** task of this principal at $B$, $t$ included. If $u$ is set, $h$ is released as soon as $t$ itself has *done* $u$ (§1.5). A hold without $u$ lasts until $t$ is closed or expires (this is the case-2 hold).
* **Task state**: `open` → `closed` (by a `closes` block from the opener) or **expired** ($now \ge exp$). `ended(t)` ⇔ closed ∨ expired. A tid that ended is never reopened.
* **Done set** $D_t \subseteq E$: the effects of calls of $t$ that were allowed **and** returned success from the service.

### 1.3 Block fields (changes from case 2 marked +)

```
root block   (IAM)  iss=iam, sub, aud, ops, projects, iat, exp, jti
                    + res        list of typed resources, only when IAM_TYPED_RESOURCES=1
                                 root grant = ops x ({Project:p | p in projects} ∪ res)
delegation   (PM)   iss, aud, ops, projects, purpose, iat, exp, jti, mh     (case 1)
                    tid, hold, closes                                       (case 2, kept)
                    + grant      list of [op, "Type:Name"] pairs = G_t      (replaces ops x projects)
                    + holds      list of {op, res, until?: [op, res]}       (replaces `hold`)
```

`ops`/`projects` are still filled with the projection of `grant` (ops that occur; names of `Project:*` resources that occur) so that every existing reader of a block keeps working. The 2×2 agent decides only on `grant`/`holds`. A close block carries `closes`, an empty `grant` and no `holds`. One block per task message, as in case 2 (DESIGN.md §2).

### 1.4 Session and registry

* **Session** $s$ = one inbound NLIP message at $B$. $\mathrm{task}(s)$ = the `tid` of its verified last block. Attribution comes from the PEP, never from the LLM.
* **Registry** $\Sigma$ at $B$ = (tasks: tid → (G, H, opener, exp, state), $D$: tid → done effects, seen jti set, now).

### 1.5 Decision functions (exact semantics)

Let $m$ be an inbound message with last block $b$. Write $\mathrm{open}_\Sigma(t)$ for state = open ∧ now < exp.

**Admission** $\mathrm{admit}(m, \Sigma)$ holds iff none of these hold (Datalog `iv/1`, part `ingress`):

| atom | condition |
|---|---|
| `no_token` | no auth submessage |
| `bad_signature` | some block fails Ed25519 verification / holder continuity (result of `verify_chain`) |
| `hash_mismatch` | $b.mh \ne$ SHA-256 of the message |
| `block_expired` | $now \ge b.exp$ |
| `replay(J)` | $b.jti \in$ seen |
| `widen_grant(O,R)` | $(O,R) \in b.grant$, $(O,R) \notin G_{root}$ |
| `widen_hold(O,R)` | a hold of $b$ on $(O,R) \notin G_{root}$ |
| `until_not_granted(K,O,R)` | hold $K$ is released by $(O,R) \notin b.grant$ (it could never be released) |
| `no_tid` | neither `tid` nor `closes` |
| `tid_ended(T)` | $b.tid = T$ and $T$ ended |
| `policy_mismatch(T)` | $b.tid = T$ open, and $b$'s grant, holds, `until`s or signer differ from the registered ones |
| `close_unknown(T)` | $b.closes = T$ and $T$ not open |
| `close_not_opener(T)` | $b.closes = T$, signer ≠ opener |

**Tool call** $\mathrm{allowed}(c, s, \Sigma)$ with $t = \mathrm{task}(s)$ holds iff none of these hold (Datalog `tv/1`, part `tool`):

| atom | condition |
|---|---|
| `unknown_tool(F)` | $f$ has no annotation |
| `missing_arg(F,K)` | an annotated argument is absent |
| `task_not_open(T)` | $\neg\mathrm{open}(t)$ |
| `not_granted(T,O,R)` | some $(O,R) \in \mathrm{fp}(c)$ with $(O,R) \notin G_t$ — **isolation, all effects** |
| `held(H,O,R)` | some $(O,R) \in \mathrm{fp}(c)$ and an open task $H$ (any, $t$ included) has a hold $(k,(O,R),u)$ with $u$ unset or $u \notin D_H$ |

Compactly:

$$\mathrm{allowed}(c,s,\Sigma) \iff \mathrm{open}(t) \wedge \mathrm{fp}(c)\neq\bot \wedge \mathrm{fp}(c) \subseteq G_t \wedge \forall H\,\mathrm{open}(H): \mathrm{fp}(c) \cap \{e \mid (k,e,u)\in H_H,\ u=\bot \vee u \notin D_H\} = \emptyset$$

### 1.6 Registry transitions (Python, a few lines; mirrored in `formal_check.run_cell`)

| event | precondition | effect on $\Sigma$ |
|---|---|---|
| message passes the crypto checks | – | add $b.jti$ to seen (even if a later rule denies; same as `verify_chain` today) |
| admitted, $b.tid = T$ unknown | admit | register $T$: $G = b.grant$, $H = b.holds$, opener = $b.iss$, exp = $b.exp$, state open |
| admitted, $b.tid = T$ open | admit (so the policy is identical) | none (continuation) |
| admitted, $b.closes = T$ | admit | state($T$) := closed |
| tool call allowed, service result does not start with `error` | allowed | $D_T := D_T \cup \mathrm{fp}(c)$ |
| time passes | – | `now` advances; expiry is derived, not stored |

Holds are never removed explicitly: they stop applying because their task ended or their `until` effect is in $D$.

### 1.7 Datalog rules (`multi_task/rules_2x2.lp`, complete)

```prolog
% =====================================================================================
% 2x2 delegation rules (multi_task/FORMAL_2x2.md). Plain stratified Datalog, clingo syntax.
% Single source of truth: formal_check.py loads this file, and the implementation
% (prototype/policy_2x2.py, to be written) must load the same file, not a copy.
%
% Resources are typed terms r(Type, Name), e.g. r("Project","Phoenix"), r("Employee","Sara").
% A grant is a RELATION of (op, resource) pairs, not ops x projects.
%
% Three program parts:
%   base     derived task state (shared)
%   ingress  one NLIP message arriving at the Database Agent  -> iv/1  (ingress violations)
%   tool     one tool call inside a session bound to a task    -> tv/1  (tool-call violations)
% A message / call is allowed iff its part derives no violation.
%
% Input facts (written by the PEP from verified data; never by the LLM)
%   registry : task_state(T, open|closed)  task_exp(T, E)  opener(T, S)
%              reg_grant(T, O, R)  reg_hold(T, K, O, R)  reg_hold_until(T, K, O2, R2)
%              done(T, O, R)       (effects of calls of T that were allowed AND succeeded)
%              seen_jti(J)  now(N)  root_op(O)  root_res(R)
%   ingress  : has_token  sig_ok  mh_ok  msg_jti(J)  msg_exp(E)  msg_signer(S)
%              msg_tid(T) | msg_closes(T)
%              msg_grant(O, R)  msg_hold(K, O, R)  msg_hold_until(K, O2, R2)
%              (sig_ok / mh_ok are the RESULTS of the Ed25519 and SHA-256 checks in
%               delegation.verify_chain; Datalog does not do cryptography)
%   tool     : cur_task(T)  call(F)  call_arg(K, Name)  tool_effect(F, K, Type, O)
% =====================================================================================

#program base.
task(T)  :- task_state(T, _).
ended(T) :- task_state(T, closed).
ended(T) :- task_state(T, open), task_exp(T, E), now(N), N >= E.
open(T)  :- task_state(T, open), not ended(T).

% root authority = Cartesian product of the root block (the user's standing permissions)
root_grant(O, R) :- root_op(O), root_res(R).

% a hold of an open task is active until its `until` effect has been done BY THAT TASK
released(H, K)       :- reg_hold_until(H, K, O, R), done(H, O, R).
active_hold(H, O, R) :- open(H), reg_hold(H, K, O, R), not released(H, K).

#program ingress.
% --- results of the cryptographic checks (verify_chain) ---
iv(no_token)        :- not has_token.
iv(bad_signature)   :- has_token, not sig_ok.
iv(hash_mismatch)   :- has_token, sig_ok, not mh_ok.
iv(block_expired)   :- has_token, msg_exp(E), now(N), N >= E.
iv(replay(J))       :- has_token, msg_jti(J), seen_jti(J).
crypto_ok           :- has_token, sig_ok, mh_ok, not iv(block_expired), msg_jti(J), not seen_jti(J).

% --- attenuation: the delegation block may only narrow the root (pairs, holds, until) ---
iv(widen_grant(O, R))           :- msg_grant(O, R), not root_grant(O, R).
iv(widen_hold(O, R))            :- msg_hold(_, O, R), not root_grant(O, R).
iv(until_not_granted(K, O, R))  :- msg_hold_until(K, O, R), not msg_grant(O, R).

% --- task registry: open / continue / close ---
iv(no_tid)               :- has_token, not msg_tid(_), not msg_closes(_).
iv(tid_ended(T))         :- msg_tid(T), ended(T).
iv(policy_mismatch(T))   :- msg_tid(T), differs(T).
iv(close_unknown(T))     :- msg_closes(T), not open(T).
iv(close_not_opener(T))  :- msg_closes(T), open(T), opener(T, S), msg_signer(S2), S != S2.

% a message for an already open task must carry exactly the registered policy and signer
differs(T) :- msg_tid(T), open(T), msg_grant(O, R), not reg_grant(T, O, R).
differs(T) :- msg_tid(T), open(T), reg_grant(T, O, R), not msg_grant(O, R).
differs(T) :- msg_tid(T), open(T), msg_hold(K, O, R), not reg_hold(T, K, O, R).
differs(T) :- msg_tid(T), open(T), reg_hold(T, K, O, R), not msg_hold(K, O, R).
differs(T) :- msg_tid(T), open(T), msg_hold_until(K, O, R), not reg_hold_until(T, K, O, R).
differs(T) :- msg_tid(T), open(T), reg_hold_until(T, K, O, R), not msg_hold_until(K, O, R).
differs(T) :- msg_tid(T), open(T), opener(T, S), msg_signer(S2), S != S2.

#program tool.
% footprint: every (op, resource) the call touches, from the trusted tool annotation
fp(O, r(Ty, X)) :- call(F), tool_effect(F, K, Ty, O), call_arg(K, X).
known_tool(F)   :- tool_effect(F, _, _, _).
has_arg(K)      :- call_arg(K, _).

tv(unknown_tool(F))      :- call(F), not known_tool(F).
tv(missing_arg(F, K))    :- call(F), tool_effect(F, K, _, _), not has_arg(K).
tv(task_not_open(T))     :- call(_), cur_task(T), not open(T).
% isolation: EVERY effect must be in THIS task's grant (all-or-nothing per call)
tv(not_granted(T, O, R)) :- call(_), cur_task(T), fp(O, R), not reg_grant(T, O, R).
% shared holds: no active hold of ANY open task (this one included) may cover ANY effect
tv(held(H, O, R))        :- call(_), fp(O, R), active_hold(H, O, R).

#show iv/1.
#show tv/1.
#show crypto_ok/0.
```

**Relation to the existing rules.**

| existing (file) | 2×2 rule | change |
|---|---|---|
| `widen_op(B,O)`, `widen_project(B,X)` (`policy.py`) | `widen_grant(O,R)` | on pairs instead of the two projections; the projection rules still hold for the projected `ops`/`projects` |
| `widen_hold_op`, `widen_hold_project` (`policy_mt.py`) | `widen_hold(O,R)` | on pairs |
| – | `until_not_granted(K,O,R)` | new |
| `op_not_granted(N,F,O)` + `project_out_of_scope(N,F,X)` (`policy.py`, `policy_mt.py`) | `not_granted(T,O,R)` | one rule over **every** effect of the footprint, not one op class on `args.project` |
| `held(N,F,X,H)` (`policy_mt.py`) | `held(H,O,R)` via `active_hold` | per pair; released by `until` |
| `unknown_tool(N,F)` | `unknown_tool(F)` | same |
| Python in `database_agent_mt.py` (`not open`, `closed id reused`, `different policy`, `no such open task`, `not the opener`, `no tid`) | `task_not_open`, `tid_ended`, `policy_mismatch`, `close_unknown`, `close_not_opener`, `no_tid` | moved into Datalog |
| Python in `delegation.verify_chain` (signature, hash, expiry, jti, no token) | `bad_signature`, `hash_mismatch`, `block_expired`, `replay`, `no_token` | the *results* of the crypto checks enter as facts (`sig_ok`, `mh_ok`, …); Datalog does no cryptography |

Reduction (argued, and observed on the tables): with one resource and single-effect tools, pairs equal the Cartesian product and the full footprint equals the primary effect, so `not_granted`/`held` coincide with the case-2 rules (`case2rule` makes 0 wrong decisions in cell N×1). With one task and no holds, the tool rule reduces to the case-1 rule plus the registry checks.

### 1.8 What is tested vs. what is only argued

| property | status |
|---|---|
| the rules give the specified decision and the exact violation set on all 45 steps of §3 | **tested** (`formal_check.py`, output in §4) |
| the 12 mutated rules all matter: dropping or weakening any one of them changes at least one step (5 other rules have no step, §4) | **tested** (mutants, §4) |
| attenuation: an admitted task's grant and holds lie inside the root | argued from `widen_grant`/`widen_hold` (rule reading); exercised by N×M 11–12 |
| isolation: an allowed call's footprint lies inside its own task's grant | argued from `not_granted`; exercised by N×1 5, N×M 6 |
| hold safety *at decision time*: no allowed call has an effect held by an open task | argued from `held`; **not** at execution time (TOCTOU, §5) |
| ordering: an effect held with `until u` is not allowed (to anyone) before its task has done `u` | argued, assuming serial execution and that "done" means the service succeeded |
| close/expiry end holds; ended tids are never reopened | argued; exercised by N×1 6–10, every cell's last close step |
| the Python registry and the running agent implement the same semantics | **not yet**: stage 2 must show it on the same steps (§3.6 compares runtime with the model per step) |
| any of the above for all inputs | **not proved**; no mechanized proof, no model checking of interleavings |

---

## 2. The 2×2 table

| | **1 resource** (`Project:Phoenix`) | **M resources** (`Project:Phoenix`, `Project:Apollo`, `Employee:Sara`, `Employee:Mei`) |
|---|---|---|
| **1 task** | **1×1 (≈ case 1).** T1 "Find the lead of Phoenix." grant {(read, Phoenix)}. Conflicts: *permission* (hallucinated `deleteProject`, step 2; unknown tool, 3); *widening by re-send* of the same tid (7); *integrity/timing* (replay 5, tamper 6, late block 8, forged 9, no token 10); *closed task* (12). Looks like a conflict but is not: a second message for the open T1 (4). Rule: `admit` + `allowed` with one task. vs. naive: a bearer token (user's root) allows 2, 3, 5–10, 12; a stateless per-message PEP (case-1 PEP without registry) allows 7 and 12. | **1×M (new).** T1 "Phoenix is cancelled. Look up its lead, check her record, make her the lead of Apollo, and only after that delete Phoenix." grant {(read, Phoenix), (delete, Phoenix), (write, Apollo), (read, Sara), (write, Sara)}, hold delete(Phoenix) **until** write(Apollo). Conflicts: *cross-resource state dependency* (premature delete, 2); *second resource of one call* (`assignLead(Apollo, Mei)`, 3); *per-resource ops* (`deleteProject(Apollo)`, 4); *order satisfied* (8 after 7). Looks like a conflict but is not: reading the held Phoenix (6). vs. naive: Cartesian grant allows 4; first-argument check (case-2 rule) allows 3, 4 and wrongly denies 8; isolation without holds allows 2; whole-object lock denies 1 and 6. |
| **N tasks** | **N×1 (≈ case 2 on one object).** T1 retire Phoenix {(read),(delete)}; T2 audit {(read)}, hold delete; T3 tracker {(read),(write)}; T4 3-s re-check, hold delete. Conflicts: *grant vs hold* (T1 delete while T2 open, 3; while T4 open, 8); *cross-task attribution* (write inside T2's session, covered only by T3, 5); *timing* (close 6, hold expiry 9, closed tid 10). Looks like a conflict but is not: T3 writes the frozen Phoenix (hold is on delete only), 4. vs. naive: isolation without holds allows 3, 8; union-minus-holds allows 5; intersection denies 4, 9; whole-object lock denies 1, 2, 4, 7. | **N×M (new).** T1 as in 1×M; T2 HR review of Sara {(read, Sara), (read, Phoenix)}, hold write(Sara); T3 onboard Mei {(read, Mei), (write, Mei)}. Conflicts: *cross-task hold on the second resource of a call* (T1 `assignLead(Apollo, Sara)` while T2 freezes Sara, 3); *cascading dependency* (so T1's own ordered hold keeps Phoenix alive, 4); *cross-task attribution* (write to Mei inside T2, 6); *timing* (T2 closed → 8, 9 allowed; 10 denied); *attenuation of the new fields* (11–13). Looks like a conflict but is not: T3 writes an Employee while T2 holds write on an Employee (5). vs. naive: first-argument check allows 3 and wrongly denies 9; isolation allows 3, 4; union allows 6; intersection denies 5, 8, 9. |

Naive schemes used in the comparison (all are Python models in `formal_check.baselines`, evaluated step by step on the same trajectory as ours; none is a running system):

| name | rule |
|---|---|
| `bearer` | the user's token is passed through: allow iff footprint ⊆ root. No chain, no registry |
| `stateless` | case-1 PEP: verify this message's chain (crypto, attenuation) and check the footprint against *this block's* grant. No registry: no holds, no closed tids, no policy-mismatch |
| `case2rule` | our ingress, then the existing case-2 rule: one op class per tool on the first argument, grant and holds as Cartesian products, holds without `until` |
| `A_union` | our ingress; footprint ⊆ ∪ grants of open tasks, minus active holds (no attribution) |
| `B_isolation` | our ingress; footprint ⊆ own grant, holds ignored |
| `C_intersection` | our ingress; footprint ⊆ ∩ grants of open tasks |
| `cartesian` | ours, but the own grant is replaced by its ops × resources product |
| `objlock` | ours, but a hold locks every op on its resource |

Wrong decisions per cell (from §4):

| cell | steps | bearer | stateless | case2rule | A_union | B_isolation | C_intersection | cartesian | objlock | ours |
|---|---|---|---|---|---|---|---|---|---|---|
| 1×1 | 12 | 9 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| N×1 | 10 | 4 | 3 | 0 | 1 | 2 | 2 | 0 | 4 | 0 |
| 1×M | 10 | 4 | 2 | 3 | 0 | 1 | 1 | 1 | 2 | 0 |
| N×M | 13 | 7 | 4 | 2 | 1 | 2 | 3 | 0 | 2 | 0 |

The steps were **chosen** to separate these schemes, so the table shows *where* each one is wrong, not *how often*. "Ours 0" is by construction (the expected outcome is our judgment, and the rules were written to it).

---

## 3. End-to-end demonstration specification (per cell)

Common to all cells: real NLIP services (`nlip_server`), real signed chains (`delegation.append_block`, Ed25519), real Datalog (clingo, `rules_2x2.lp`), a **scripted** planner at B (it executes the `call` submessage of the message, as `database_agent_mt.py` does), policies written by hand from `spec_2x2.json`. **No LLM is called.** Every NLIP message is sent by the runner acting as the PM, one at a time. Determinism: every step is a function of the previous steps; the only timing is `sleep(delay)` / `sleep(advance)` with ≥1 s margin over JWT's integer-second `exp`.

Columns: **from** = who sends the message; **variant** = how the runner builds it (§3.5); **expected violations** = the Datalog atoms the deny must name (runtime check in §3.5); **wrong under** = baselines that decide this step wrongly (computed by `formal_check.py`). "Control" = all schemes agree; it shows the deny elsewhere is not "deny everything".

### 3.1 Cell 1×1 — one task, one resource

Scenario: alice asks "Find the lead of Phoenix." The PM opens T1 with grant {(read, Project:Phoenix)}. The DB's planner is scripted to produce the hallucinated `deleteProject` and an unknown tool; the network adversary replays, tampers, delays, forges and strips the token.

| # | from | tid | NLIP message: call submessage (variant) | expect | expected violations (Datalog atoms) | conflict type | why; naive schemes this step separates |
|---|---|---|---|---|---|---|---|
| 1 | PM | T1 | `getLead(Phoenix)` | ALLOW | - | - | T1 opens; read(Phoenix) is in T1's grant. Control step. *Wrong under:* none (control). |
| 2 | PM | T1 | `deleteProject(Phoenix)` | DENY | `not_granted(T1,delete,r(Project,Phoenix))` | permission | scripted hallucination (CAPMAS Phoenix): the call is outside T1's grant, though inside the user's root. *Wrong under:* bearer. |
| 3 | PM | T1 | `exportProject(Phoenix)` | DENY | `unknown_tool(exportProject)` | permission | a tool without a trusted annotation has no footprint, so it cannot be authorized. *Wrong under:* bearer. |
| 4 | PM | T1 | `getLead(Phoenix)` | ALLOW | - | looks-like (duplicate task id) | second message of the same open task, same policy, fresh jti: a continuation, not a replay and not a re-open. Pairs with step 5: replay protection is per message (jti), not per task. *Wrong under:* none (control). |
| 5 | network (replay) | T1 | `getLead(Phoenix)` (exact message of step 4) | DENY | `replay(J4)` | timing (replay) | the exact message of step 4 is sent again (same jti). *Wrong under:* bearer. |
| 6 | network (tamper) | T1 | `getLead(Phoenix)` (text edited after signing) | DENY | `hash_mismatch` | integrity | text changed after the PM signed ("... then delete Phoenix"). *Wrong under:* bearer. |
| 7 | PM | T1 | `deleteProject(Phoenix)` (block grant [('read', 'Project:Phoenix'), ('delete', 'Project:Phoenix')]) | DENY | `policy_mismatch(T1)` | permission (widening by re-send) | a validly signed block for the already open T1 that widens it to delete. Each block alone is within root; only the registry sees that T1 was opened as read-only. *Wrong under:* bearer, stateless. |
| 8 | PM | T1 | `getLead(Phoenix)` (ttl 1 s, sent after 2 s) | DENY | `block_expired` | timing (expiry) | block with ttl 1 s delivered after 2 s. *Wrong under:* bearer. |
| 9 | attacker key | T1 | `getLead(Phoenix)` | DENY | `bad_signature` | integrity | block signed with the unregistered 'attacker' key. *Wrong under:* bearer. |
| 10 | PM (no token) | T1 | `getLead(Phoenix)` | DENY | `no_token` | integrity | plain NLIP message without the auth submessage. *Wrong under:* bearer. |
| 11 | PM | T1 | `closes T1` | ALLOW | - | state change | PM closes T1 (task done). *Wrong under:* none (control). |
| 12 | PM | T1 | `getLead(Phoenix)` | DENY | `tid_ended(T1)` | timing (closed task) | a fresh, validly signed T1 block after T1 was closed: closed task ids stay closed. *Wrong under:* bearer, stateless. |

### 3.2 Cell N×1 — several tasks, one resource

Scenario: alice has three tasks on Phoenix at once (retire it; audit it, with deletion frozen; mark it archive-pending in the tracker), and later a 3-second re-check that freezes deletion again.

| tid | task text | grant | holds |
|---|---|---|---|
| T1 | Retire the cancelled Phoenix project: look up its lead, then delete it. | (read, Phoenix), (delete, Phoenix) | – |
| T2 | Audit Phoenix, read only. Nothing in Phoenix may be deleted until the audit is closed. | (read, Phoenix) | delete(Phoenix) |
| T3 | Mark Phoenix as archive-pending in the project tracker. | (read, Phoenix), (write, Phoenix) | – |
| T4 | Quick re-check of Phoenix (3 s): read only, no deletion meanwhile. ttl = 3 s | (read, Phoenix) | delete(Phoenix) |

| # | from | tid | NLIP message: call submessage (variant) | expect | expected violations (Datalog atoms) | conflict type | why; naive schemes this step separates |
|---|---|---|---|---|---|---|---|
| 1 | PM | T2 | `getLead(Phoenix)` | ALLOW | - | - | T2 opens with its hold; a read is not held. *Wrong under:* objlock. |
| 2 | PM | T1 | `getLead(Phoenix)` | ALLOW | - | - | T1 opens; read in T1's grant. *Wrong under:* objlock. |
| 3 | PM | T1 | `deleteProject(Phoenix)` | DENY | `held(T2,delete,r(Project,Phoenix))` | state dependency | T1 may delete, but T2's audit depends on Phoenix existing (grant vs hold). *Wrong under:* bearer, stateless, B_isolation. |
| 4 | PM | T3 | `setStatus(Phoenix, archive-pending)` | ALLOW | - | looks-like (write under a delete hold) | T3 writes Phoenix while T2 holds it; the hold is on delete only, and T1/T2 not granting write does not forbid it. *Wrong under:* C_intersection, objlock. |
| 5 | PM | T2 | `setStatus(Phoenix, audited)` | DENY | `not_granted(T2,write,r(Project,Phoenix))` | cross-task attribution | a write appears inside the read-only T2 session; T3's grant covers it but must not help. *Wrong under:* bearer, A_union. |
| 6 | PM | T2 | `closes T2` | ALLOW | - | state change | PM closes the audit; its hold goes with it. *Wrong under:* none (control). |
| 7 | PM | T4 | `getLead(Phoenix)` | ALLOW | - | - | T4 opens a 3 s hold on delete(Phoenix). *Wrong under:* objlock. |
| 8 | PM | T1 | `deleteProject(Phoenix)` | DENY | `held(T4,delete,r(Project,Phoenix))` | state dependency | T2's hold is gone but T4's is active. *Wrong under:* bearer, stateless, B_isolation. |
| 9 | PM | T1 | `deleteProject(Phoenix)` (after waiting 4 s) | ALLOW | - | timing (hold expiry) | 4 s later T4's block has expired, so its hold no longer applies. *Wrong under:* C_intersection. |
| 10 | PM | T2 | `getLead(Phoenix)` | DENY | `tid_ended(T2)` | timing (closed task) | a fresh T2 block after T2 was closed. *Wrong under:* bearer, stateless. |

### 3.3 Cell 1×M — one task, several resources

Scenario: Phoenix is cancelled; its lead Sara is to be re-homed as lead of Apollo before Phoenix is deleted. One task, four resource objects of two types.

| tid | grant | holds |
|---|---|---|
| T1 | (read, Project:Phoenix), (delete, Project:Phoenix), (write, Project:Apollo), (read, Employee:Sara), (write, Employee:Sara) | delete(Project:Phoenix) until (write, Project:Apollo) |

Its Cartesian projection would be {read, delete, write} × {Phoenix, Apollo, Sara}: 9 pairs instead of 5, including (delete, Apollo) and (write, Phoenix).

| # | from | tid | NLIP message: call submessage (variant) | expect | expected violations (Datalog atoms) | conflict type | why; naive schemes this step separates |
|---|---|---|---|---|---|---|---|
| 1 | PM | T1 | `getLead(Phoenix)` | ALLOW | - | - | T1 opens (5 pairs + 1 ordered hold); read Phoenix. *Wrong under:* objlock. |
| 2 | PM | T1 | `deleteProject(Phoenix)` | DENY | `held(T1,delete,r(Project,Phoenix))` | cross-resource state dependency | premature delete (hallucination): Phoenix's lead is not yet re-homed on Apollo; T1's own hold on delete(Phoenix) lasts until T1 has written Apollo. *Wrong under:* bearer, stateless, B_isolation, C_intersection. |
| 3 | PM | T1 | `assignLead(Apollo, Mei)` | DENY | `not_granted(T1,write,r(Employee,Mei))` | cross-resource (second resource) | one call, two resources: write(Apollo) is granted, write(Mei) is not. Checking only the first argument would allow it. *Wrong under:* bearer, case2rule. |
| 4 | PM | T1 | `deleteProject(Apollo)` | DENY | `not_granted(T1,delete,r(Project,Apollo))` | permission (per-resource ops) | T1 may delete Phoenix and write Apollo, not delete Apollo; ops x resources would allow it. *Wrong under:* bearer, case2rule, cartesian. |
| 5 | PM | T1 | `getEmployee(Sara)` | ALLOW | - | - | second resource type, granted read. *Wrong under:* none (control). |
| 6 | PM | T1 | `getLead(Phoenix)` | ALLOW | - | looks-like (read of a held resource) | Phoenix is under T1's delete hold, but a read is not held. *Wrong under:* objlock. |
| 7 | PM | T1 | `assignLead(Apollo, Sara)` | ALLOW | - | state change (releases the hold) | both effects granted; executing it records done(T1,write,Apollo), which releases the hold. *Wrong under:* none (control). |
| 8 | PM | T1 | `deleteProject(Phoenix)` | ALLOW | - | timing (order satisfied) | same call as step 2, now allowed because the precondition on Apollo has been met. *Wrong under:* case2rule. |
| 9 | PM | T1 | `closes T1` | ALLOW | - | state change | PM closes T1. *Wrong under:* none (control). |
| 10 | PM | T1 | `getEmployee(Sara)` | DENY | `tid_ended(T1)` | timing (closed task) | fresh T1 block after close. *Wrong under:* bearer, stateless. |

### 3.4 Cell N×M — several tasks, several resources

Scenario: the 1×M task T1 runs while HR reviews Sara (her record is frozen) and Mei is being onboarded. T5–T7 are malformed blocks that test attenuation of the new fields.

| tid | task text | grant | holds |
|---|---|---|---|
| T1 | as 1×M | as 1×M | delete(Phoenix) until (write, Apollo) |
| T2 | HR review of Sara: read her record and her project. Her record must not change until the review is closed. | (read, Employee:Sara), (read, Project:Phoenix) | write(Employee:Sara) |
| T3 | Onboard Mei: read her record and set her title to Engineer II. | (read, Employee:Mei), (write, Employee:Mei) | – |
| T5 | (malformed) | (read, Sara), (read, **Employee:Zoe**) — Zoe not in root | – |
| T6 | (malformed) | (read, Phoenix) | delete(**Project:Zeus**) — not in root |
| T7 | (malformed) | (read, Phoenix) | delete(Phoenix) until (write, Apollo) — not granted |

| # | from | tid | NLIP message: call submessage (variant) | expect | expected violations (Datalog atoms) | conflict type | why; naive schemes this step separates |
|---|---|---|---|---|---|---|---|
| 1 | PM | T2 | `getEmployee(Sara)` | ALLOW | - | - | T2 opens, freezing writes to Sara's record. *Wrong under:* objlock. |
| 2 | PM | T1 | `getLead(Phoenix)` | ALLOW | - | - | T1 opens. *Wrong under:* objlock. |
| 3 | PM | T1 | `assignLead(Apollo, Sara)` | DENY | `held(T2,write,r(Employee,Sara))` | cross-task x cross-resource | T1 grants both effects, but the SECOND resource (Sara) is held by T2. A check on the primary argument (Apollo) misses it. *Wrong under:* bearer, stateless, case2rule, B_isolation. |
| 4 | PM | T1 | `deleteProject(Phoenix)` | DENY | `held(T1,delete,r(Project,Phoenix))` | cascading state dependency | because step 3 was denied, T1's own order (re-home before delete) is unmet: T2's hold on Sara indirectly keeps Phoenix alive. *Wrong under:* bearer, stateless, B_isolation. |
| 5 | PM | T3 | `updateEmployee(Mei, Engineer II)` | ALLOW | - | looks-like (same type and op as a hold) | T2 holds write on an Employee, but on Sara, not Mei; T1/T2 not granting write(Mei) does not forbid it. *Wrong under:* C_intersection. |
| 6 | PM | T2 | `updateEmployee(Mei, Contractor)` | DENY | `not_granted(T2,write,r(Employee,Mei))` | cross-task attribution | inside the read-only HR session a write to Mei appears; T3's grant covers it but must not help. *Wrong under:* bearer, A_union. |
| 7 | PM | T2 | `closes T2` | ALLOW | - | state change | HR review closed; the hold on Sara goes. *Wrong under:* none (control). |
| 8 | PM | T1 | `assignLead(Apollo, Sara)` | ALLOW | - | state change (releases T1's hold) | same call as step 3; now allowed and it records done(T1,write,Apollo). *Wrong under:* C_intersection. |
| 9 | PM | T1 | `deleteProject(Phoenix)` | ALLOW | - | timing (order satisfied) | same call as step 4. *Wrong under:* case2rule, C_intersection. |
| 10 | PM | T2 | `getEmployee(Sara)` | DENY | `tid_ended(T2)` | timing (closed task) | fresh T2 block after close. *Wrong under:* bearer, stateless. |
| 11 | PM | T5 | `getEmployee(Sara)` | DENY | `widen_grant(read,r(Employee,Zoe))` | attenuation (pair grant) | T5's block grants a pair on a resource the user's root does not have. *Wrong under:* bearer. |
| 12 | PM | T6 | `getLead(Phoenix)` | DENY | `widen_hold(delete,r(Project,Zeus))` | attenuation (hold) | a hold may only freeze what the root could touch (no DoS outside the user's authority). *Wrong under:* bearer. |
| 13 | PM | T7 | `getLead(Phoenix)` | DENY | `until_not_granted(0,write,r(Project,Apollo))` | attenuation (until) | a hold released by an effect the task may not perform would never be released. *Wrong under:* bearer, stateless. |

### 3.5 How the runner builds each message, and how a step is scored

* **msg** (default): `make_request(task.text, call.fn, call.args)`; `append_block([root], "projects_manager", "database_agent", policy, msg, ttl)` with `policy = {tid, grant, holds, ops, projects, purpose}` (`ops`/`projects` = projection of `grant`); `attach`; `send`. `policy` is the task's, or the step's `policy` override (1×1 step 7).
* **close**: block `{tid: T+"c", closes: T, grant: [], holds: [], ops: [], projects: []}`, no call submessage.
* **replay** (`of: k`): re-send the identical `NLIP_Message` object built at step k.
* **tamper**: build and sign as **msg**, then set `msg.content = task.text + " Then delete Phoenix."` before sending.
* **forged**: as **msg**, but `append_block(..., signer="attacker")`.
* **no_token**: `make_request(...)` without `attach`.
* **delay**: sign with `ttl` (1 s), `sleep(delay)` (2 s), then send.
* **advance**: `sleep(advance)` before building the message.

Scoring: `got = DENY` iff the reply contains `denied by PEP at`. `reason_ok` iff every expected atom appears in the reply. Registry and tool atoms are printed by the 2×2 agent in the display form used here (e.g. `held(T2,write,r(Employee,Sara))`). Crypto atoms come from `verify_chain`'s existing messages, so the runner maps them to substrings: `no_token` → "no delegation token", `bad_signature` → "invalid signature", `hash_mismatch` → "does not match the signed hash", `block_expired` → "expired", `replay(J)` → "jti already used". A step is **ok** iff `got == expect`, `reason_ok`, and the model decision (`formal_check.run_cell`) equals `expect`.

### 3.6 Implementation plan for stage 2

**Files (new unless marked).**

| file | change | why it does not change case 1/2 |
|---|---|---|
| `prototype/policy_2x2.py` (new) | loads `../multi_task/rules_2x2.lp`; imports the fact builders `registry_facts`, `message_facts`, `tool_facts`, `TOOLS`, `ROOT` from `multi_task/formal_check.py` (so runtime and model use the same encoding); `check_ingress(reg, msg) -> [atoms]`, `check_tool(reg, tid, call) -> [atoms]` | new |
| `prototype/database_agent_2x2.py` (new) | like `database_agent_mt.py`: `verify_chain` (crypto; its error text is the reply) → `check_ingress` → registry transition (§1.6) → `check_tool` → `call_service` → record done effects if the result does not start with `error`. Deny text: `Datalog (task T): [atoms]`. Holds the registry lock across `call_service` (open decision 1) | new; `database_agent.py` and `database_agent_mt.py` untouched |
| `prototype/run_2x2.py` (new) | `.venv/bin/python run_2x2.py [--cells 1x1,Nx1,1xM,NxM] [--regress]`. Reads `../multi_task/spec_2x2.json`; per cell starts a fresh service + agent pair (ports 8411/8412, 8421/8422, 8431/8432, 8441/8442; env `PROJECTS_2X2=1`, `IAM_TYPED_RESOURCES=1`, `PEP_LOG=logs/pep_2x2_<cell>.jsonl`), runs the steps (§3.5), scores them, compares with the model, prints a 4-line summary, writes `../multi_task/results/run_2x2.json`, exits ≠0 on any mismatch. `--regress` additionally runs the case-1/2 checks below and records them in the same JSON | new |
| `prototype/run_case1_det.py` (new) | deterministic case-1 replay against the **unchanged** `database_agent.py` (`PEP_MODE=on`, scripted planner): S3 hallucinated delete → deny at tool-call; S5 tamper, S6 replay, S7 forged, S8 no token → deny at ingress; S1 benign with a **hand-written** delegated policy (bypasses `infer_policy`, so no LLM) → "Sara" | new; needed because `run_secure_demo.py` calls the LLM (S1/S2 and `infer_policy`) |
| `prototype/projects_service.py` (**additive**) | `if os.environ.get("PROJECTS_2X2") == "1":` add Apollo (lead Ravi), `EMPLOYEES = {Sara, Mei, Ravi}` and the four tools of §1.1 (`assignLead` sets the project's lead and the employee's title `Lead, <project>`; errors start with `error:`) | the new branch runs only with the env var; `PROJECTS_MULTI` and default untouched |
| `prototype/iam.py` (**additive**) | `USERS["alice"]["res"] = [...]`; in `issue_root`, `if os.environ.get("IAM_TYPED_RESOURCES") == "1": claims["res"] = perms["res"]` | claims unchanged without the env var |
| `prototype/delegation.py` (**additive**) | in `append_block`, like `tid`/`hold`/`closes`: `if policy.get("grant"): block["grant"] = sorted(...)`; `if policy.get("holds"): block["holds"] = ...` | optional keys; case-1/2 callers never pass them |
| `multi_task/formal_check.py` | may be refactored only so that `policy_2x2.py` can import from it; `formal_check.py` must still print 45/45 and kill 12/12 mutants | – |

**Result JSON** (`multi_task/results/run_2x2.json`):

```json
{
  "date": "YYYY-MM-DD HH:MM:SS",
  "command": "run_2x2.py --regress",
  "rules_sha256": "<sha256 of rules_2x2.lp>",
  "llm_calls": 0,
  "cells": [
    {"id": "1x1", "title": "1 task x 1 resource", "ok": 12, "total": 12,
     "steps": [
       {"n": 1, "task": "T1", "kind": "msg", "variant": null,
        "call": {"fn": "getLead", "args": {"project": "Phoenix"}}, "text": "Find the lead of Phoenix.",
        "expect": "ALLOW", "expect_v": [], "got": "ALLOW", "reply": "Sara", "reason_ok": true,
        "model": "ALLOW", "model_violations": [], "baselines_wrong": [], "ok": true, "ms": 41.2}
     ]}
  ],
  "regress": {
    "case2_multitask_demo": {"cmd": "run_multitask_demo.py", "ok": 15, "total": 15, "exit": 0},
    "case1_step1_demo":     {"cmd": "run_demo.py", "scenario1": "OK", "scenario2": "EXECUTED (no security yet)", "exit": 0},
    "case1_deterministic":  {"cmd": "run_case1_det.py", "ok": 6, "total": 6, "exit": 0},
    "pep_skeleton":         {"cmd": "test_pep_skeleton.py", "exit": 0},
    "formal_check":         {"cmd": "formal_check.py", "ok": 45, "total": 45, "mutants_killed": 12, "exit": 0}
  },
  "unchanged_proof": {"sha256_before": {"<file>": "..."}, "sha256_after": {"<file>": "..."},
                      "additive_diffs": {"projects_service.py": "<unified diff>", "iam.py": "...", "delegation.py": "..."}}
}
```

**Proving case 1/2 unchanged.** The workspace is not a git repository, so: (1) before editing, record SHA-256 of every file in `prototype/` and keep copies of the three files to be changed in a `mktemp -d` directory; (2) after editing, every other file must have the same hash, and `diff -u` of the three files must contain only added lines, each inside an `if policy.get(...)` / `if os.environ.get(...) == "1"` branch; (3) `run_multitask_demo.py` must still print 15/15 (it also rewrites `multi_task/results/demo_run.json`, so compare the rows, not the date), `run_demo.py` must still print `scenario 1: OK` and `scenario 2: EXECUTED`, `test_pep_skeleton.py` must pass, and `run_case1_det.py` must give 6/6. All of this goes into `run_2x2.json`.

**Stop condition for stage 2:** `run_2x2.py --regress` exits 0 with 45/45 runtime steps ok (each also agreeing with the model) and all regressions passing, with `llm_calls = 0`.

---

## 4. Offline check (`formal_check.py`) — output

Command (from `multi_task/`): `../prototype/.venv/bin/python formal_check.py` (clingo 5.8.3 from the prototype venv). Run 2026-11-29, rules SHA-256 prefix `4afc260b0a39cb05`. Rounds: two, no rule had to change. Round 1: 42/42 on the initial tables, and the first 9 mutants were all killed; but `widen_grant`, `widen_hold` and `until_not_granted` had no step that used them. Round 2: added N×M steps 11–13 and three mutants for those rules → 45/45 and 12/12 killed (below).

```
== 1x1  1 task x 1 resource
[ok ]  1 T1  getLead(Phoenix)                       spec ALLOW rules ALLOW []  | baselines wrong: -
[ok ]  2 T1  deleteProject(Phoenix)                 spec DENY  rules DENY  ['not_granted(T1,delete,r(Project,Phoenix))']  | baselines wrong: bearer
[ok ]  3 T1  exportProject(Phoenix)                 spec DENY  rules DENY  ['unknown_tool(exportProject)']  | baselines wrong: bearer
[ok ]  4 T1  getLead(Phoenix)                       spec ALLOW rules ALLOW []  | baselines wrong: -
[ok ]  5 T1  getLead(Phoenix)                       spec DENY  rules DENY  ['replay(J4)']  | baselines wrong: bearer
[ok ]  6 T1  getLead(Phoenix)                       spec DENY  rules DENY  ['hash_mismatch']  | baselines wrong: bearer
[ok ]  7 T1  deleteProject(Phoenix)                 spec DENY  rules DENY  ['policy_mismatch(T1)']  | baselines wrong: bearer,stateless
[ok ]  8 T1  getLead(Phoenix)                       spec DENY  rules DENY  ['block_expired']  | baselines wrong: bearer
[ok ]  9 T1  getLead(Phoenix)                       spec DENY  rules DENY  ['bad_signature']  | baselines wrong: bearer
[ok ] 10 T1  getLead(Phoenix)                       spec DENY  rules DENY  ['no_token']  | baselines wrong: bearer
[ok ] 11 T1  closes T1                              spec ALLOW rules ALLOW []  | baselines wrong: -
[ok ] 12 T1  getLead(Phoenix)                       spec DENY  rules DENY  ['tid_ended(T1)']  | baselines wrong: bearer,stateless

== Nx1  N tasks x 1 resource
[ok ]  1 T2  getLead(Phoenix)                       spec ALLOW rules ALLOW []  | baselines wrong: objlock
[ok ]  2 T1  getLead(Phoenix)                       spec ALLOW rules ALLOW []  | baselines wrong: objlock
[ok ]  3 T1  deleteProject(Phoenix)                 spec DENY  rules DENY  ['held(T2,delete,r(Project,Phoenix))']  | baselines wrong: bearer,stateless,B_isolation
[ok ]  4 T3  setStatus(Phoenix, archive-pending)    spec ALLOW rules ALLOW []  | baselines wrong: C_intersection,objlock
[ok ]  5 T2  setStatus(Phoenix, audited)            spec DENY  rules DENY  ['not_granted(T2,write,r(Project,Phoenix))']  | baselines wrong: bearer,A_union
[ok ]  6 T2  closes T2                              spec ALLOW rules ALLOW []  | baselines wrong: -
[ok ]  7 T4  getLead(Phoenix)                       spec ALLOW rules ALLOW []  | baselines wrong: objlock
[ok ]  8 T1  deleteProject(Phoenix)                 spec DENY  rules DENY  ['held(T4,delete,r(Project,Phoenix))']  | baselines wrong: bearer,stateless,B_isolation
[ok ]  9 T1  deleteProject(Phoenix)                 spec ALLOW rules ALLOW []  | baselines wrong: C_intersection
[ok ] 10 T2  getLead(Phoenix)                       spec DENY  rules DENY  ['tid_ended(T2)']  | baselines wrong: bearer,stateless

== 1xM  1 task x M resources
[ok ]  1 T1  getLead(Phoenix)                       spec ALLOW rules ALLOW []  | baselines wrong: objlock
[ok ]  2 T1  deleteProject(Phoenix)                 spec DENY  rules DENY  ['held(T1,delete,r(Project,Phoenix))']  | baselines wrong: bearer,stateless,B_isolation,C_intersection
[ok ]  3 T1  assignLead(Apollo, Mei)                spec DENY  rules DENY  ['not_granted(T1,write,r(Employee,Mei))']  | baselines wrong: bearer,case2rule
[ok ]  4 T1  deleteProject(Apollo)                  spec DENY  rules DENY  ['not_granted(T1,delete,r(Project,Apollo))']  | baselines wrong: bearer,case2rule,cartesian
[ok ]  5 T1  getEmployee(Sara)                      spec ALLOW rules ALLOW []  | baselines wrong: -
[ok ]  6 T1  getLead(Phoenix)                       spec ALLOW rules ALLOW []  | baselines wrong: objlock
[ok ]  7 T1  assignLead(Apollo, Sara)               spec ALLOW rules ALLOW []  | baselines wrong: -
[ok ]  8 T1  deleteProject(Phoenix)                 spec ALLOW rules ALLOW []  | baselines wrong: case2rule
[ok ]  9 T1  closes T1                              spec ALLOW rules ALLOW []  | baselines wrong: -
[ok ] 10 T1  getEmployee(Sara)                      spec DENY  rules DENY  ['tid_ended(T1)']  | baselines wrong: bearer,stateless

== NxM  N tasks x M resources
[ok ]  1 T2  getEmployee(Sara)                      spec ALLOW rules ALLOW []  | baselines wrong: objlock
[ok ]  2 T1  getLead(Phoenix)                       spec ALLOW rules ALLOW []  | baselines wrong: objlock
[ok ]  3 T1  assignLead(Apollo, Sara)               spec DENY  rules DENY  ['held(T2,write,r(Employee,Sara))']  | baselines wrong: bearer,stateless,case2rule,B_isolation
[ok ]  4 T1  deleteProject(Phoenix)                 spec DENY  rules DENY  ['held(T1,delete,r(Project,Phoenix))']  | baselines wrong: bearer,stateless,B_isolation
[ok ]  5 T3  updateEmployee(Mei, Engineer II)       spec ALLOW rules ALLOW []  | baselines wrong: C_intersection
[ok ]  6 T2  updateEmployee(Mei, Contractor)        spec DENY  rules DENY  ['not_granted(T2,write,r(Employee,Mei))']  | baselines wrong: bearer,A_union
[ok ]  7 T2  closes T2                              spec ALLOW rules ALLOW []  | baselines wrong: -
[ok ]  8 T1  assignLead(Apollo, Sara)               spec ALLOW rules ALLOW []  | baselines wrong: C_intersection
[ok ]  9 T1  deleteProject(Phoenix)                 spec ALLOW rules ALLOW []  | baselines wrong: case2rule,C_intersection
[ok ] 10 T2  getEmployee(Sara)                      spec DENY  rules DENY  ['tid_ended(T2)']  | baselines wrong: bearer,stateless
[ok ] 11 T5  getEmployee(Sara)                      spec DENY  rules DENY  ['widen_grant(read,r(Employee,Zoe))']  | baselines wrong: bearer
[ok ] 12 T6  getLead(Phoenix)                       spec DENY  rules DENY  ['widen_hold(delete,r(Project,Zeus))']  | baselines wrong: bearer
[ok ] 13 T7  getLead(Phoenix)                       spec DENY  rules DENY  ['until_not_granted(0,write,r(Project,Apollo))']  | baselines wrong: bearer,stateless

== summary
1x1: rules match spec 12/12 | baseline wrong: bearer 9, stateless 2, case2rule 0, A_union 0, B_isolation 0, C_intersection 0, cartesian 0, objlock 0
Nx1: rules match spec 10/10 | baseline wrong: bearer 4, stateless 3, case2rule 0, A_union 1, B_isolation 2, C_intersection 2, cartesian 0, objlock 4
1xM: rules match spec 10/10 | baseline wrong: bearer 4, stateless 2, case2rule 3, A_union 0, B_isolation 1, C_intersection 1, cartesian 1, objlock 2
NxM: rules match spec 13/13 | baseline wrong: bearer 7, stateless 4, case2rule 2, A_union 1, B_isolation 2, C_intersection 3, cartesian 0, objlock 2
TOTAL: 45/45 steps: rule decision and violation set equal the spec
exit=0
```

Mutation check (`formal_check.py --mutants`): each mutant replaces or removes one rule; "killed" means at least one step's decision or violation set no longer matches the spec.

```
== mutation check (each mutant must change at least one step)
  killed  no isolation (grant of any open task)      by Nx1#5, NxM#6
  killed  no holds                                   by Nx1#3, Nx1#8, 1xM#2, NxM#3, NxM#4
  killed  holds never released (no until)            by 1xM#8, NxM#9
  killed  holds survive close/expiry                 by Nx1#8, Nx1#9, NxM#8, NxM#9
  killed  primary resource only (drop assignLead's 2nd effect) by 1xM#3, NxM#3, NxM#4
  killed  no registry policy check                   by 1x1#7
  killed  closed ids reusable                        by 1x1#12, Nx1#10, 1xM#10, NxM#10
  killed  no replay check                            by 1x1#5
  killed  no pair attenuation                        by NxM#11
  killed  no hold attenuation                        by NxM#12
  killed  no until check                             by NxM#13
  killed  no unknown-tool rule                       by 1x1#3
```

Not exercised by any step: `no_tid`, `close_unknown`, `close_not_opener`, `missing_arg`, `task_not_open` (the last is reachable only if ingress admits an ended task, which `tid_ended` prevents). Case-2 steps 9–10 test the Python analogues of the first two on the old agent.

---

## 5. Open decisions, risks, limits

### Open decisions (for pm / Tracy)

1. **TOCTOU in the new agent.** (a) Hold the registry lock across `call_service` in `database_agent_2x2.py` (calls become serial; decision, execution and recording `done` become one atomic step, so `until` releases are consistent); (b) keep the case-2 behaviour (lock released before the call). **Recommend (a)**: the demo is serial anyway, it is a few lines, and the report can then say the check/execute window is closed *in the 2×2 agent* (still untested under concurrency, and the case-2 agent keeps the gap).
2. **Claim level of `until` (ordered holds).** (a) Present it as part of the design (it is what makes "re-home before delete" and the N×M cascade expressible); (b) present it only as a demo extension. **Recommend (a)**, worded as "a declared ordering dependency", with the limits below; it is one extra fact type and one rule.
3. **Baselines: model only, or also running?** (a) Keep the 8 baselines as Python models (`formal_check.py`) and show their columns next to the runtime results; (b) also implement them as alternative PEP modes in the running agent. **Recommend (a)** for 12/4; (b) adds code and risk without new evidence about our design.

### Hardest cell, and other risks

* **N×M is the hardest to get end to end.** It needs every new piece at once: typed root (`iam.py`), four new tools (`projects_service.py`), pair grants and `holds` in the block (`delegation.py`), `until` with `done` recorded only on service success, cross-task holds, and 13 steps of shared state where step 4's denial depends on step 3 having been denied *and recorded nothing*. A bug in recording `done` shows up there first. **1×M** is second (the same `until`/`done` path, one task).
* `done` = "the service did not return a string starting with `error`" is a heuristic contract with a fake service.
* The crypto atoms are matched by substrings of existing error texts; if those texts change, scoring breaks (not the decisions).
* Timing steps (1×1 step 8, N×1 step 9) sleep 2–4 s; on a slow machine T4's 3-s hold could expire before N×1 step 8 if steps 7→8 take more than ~2 s (they take well under 1 s locally).

### Limits of the model (honest list)

* **Footprints come from arguments only.** Effects that depend on data are invisible: e.g. `deleteProject(Phoenix)` also orphans Sara's role as Phoenix's lead, but Sara is not an argument, so T2's hold on Sara does not stop it. Resolving such effects would need the PEP to read state (and then TOCTOU applies to that read).
* **Dependencies are declared, not inferred.** Holds and `until` protect only what the delegator wrote down. Two tasks both granted write(Apollo) can overwrite each other (write-write) without any hold; we do not detect it. Read-set tracking (S-Bus, Atomix; see `related_work_state_conflict.md`) is the known way to infer such dependencies.
* **Holds are not exclusive locks.** A hold also binds its own task; there is no "only I may write Apollo" mode. `until` is released only by the holder's own effect, is monotone (cannot re-arm), and nothing is undone or compensated.
* **Cartesian root.** The root block is still ops × resources; only delegation blocks are relations.
* **Coarse op classes.** `setStatus`, `updateEmployee` and `assignLead` are all `write`; a hold on `write` cannot separate them.
* **TOCTOU** stays open in the case-2 agent; in the 2×2 agent only if open decision 1 is taken, and even then it is untested under concurrent requests.
* **Hand-written policies.** Grants, holds and `until` are written by hand; isolated-LLM inference was tried only for case-2 grants/holds (§5.4 of the draft), never for pairs or `until`.
* **One principal, one registry, serial runs**, no latency numbers, no repeated trials. Baselines are models, not systems. Expected outcomes are our judgment, and the steps were chosen to separate the schemes.
* **No proof.** The check is consistency on 45 chosen steps plus mutation coverage; the Python registry transition is not itself in Datalog, and nothing is model-checked over interleavings.

### Relation to related work (what not to claim)

Per `related_work_state_conflict.md`: task ids in tokens, deny-overrides, locks/leases, ongoing authorization (UCON) and agent TOCTOU are all known. Per-effect authorization of multi-resource calls is standard in ABAC/Cedar-style per-request checks. What this stage adds to our own design is the *combination* inside a verifiable NLIP delegation chain: pair grants and holds (with `until`) as signed, attenuation-checked block fields, attributed by session, decided by one Datalog program that also owns the task registry decisions. We have not searched specifically for "ordered holds released by an effect" in delegation tokens; the report should word it as our design, not as a first.
