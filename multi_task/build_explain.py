"""Builds explain.html (self-contained, no external requests) from the real run results.

Reads  results/demo_run.json   (written by prototype/run_multitask_demo.py)
       results/strategies.json (written by prototype/strategies.py)
and decodes real delegation blocks produced by prototype/delegation.py (claims only, signature dropped).

Run: ../prototype/.venv/bin/python build_explain.py
"""
from __future__ import annotations

import html
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.join(HERE, "..", "prototype")
sys.path.insert(0, PROTO)
os.chdir(PROTO)

from nlip_sdk.nlip import NLIP_Factory  # noqa: E402

from delegation import _claims, append_block  # noqa: E402
from iam import issue_root  # noqa: E402

E = html.escape


def sample_blocks() -> dict[str, dict]:
    root_tok = issue_root("alice", "projects_manager")
    out = {"root": _claims(root_tok)}
    msg = NLIP_Factory.create_text("sample")
    for name, pol in {
        "case1": {"ops": ["read"], "projects": ["Phoenix"], "purpose": "Find the lead of Phoenix."},
        "T2": {"tid": "T2", "ops": ["read"], "projects": ["Apollo", "Phoenix"], "purpose": "read-only audit; Phoenix frozen",
               "hold": {"ops": ["delete"], "projects": ["Phoenix"]}},
        "T2c": {"tid": "T2c", "ops": [], "projects": [], "closes": "T2", "purpose": ""},
    }.items():
        out[name] = _claims(append_block([root_tok], "projects_manager", "database_agent", pol, msg)[-1])
    for b in out.values():           # shorten for display
        for k in ("iat", "exp"):
            if k in b:
                b[k] = f"<{k}>"
        for k in ("jti", "mh"):
            if k in b:
                b[k] = b[k][:8] + "…"
    return out


def code(obj: dict) -> str:
    return "<pre>" + E(json.dumps(obj, indent=1, ensure_ascii=False)) + "</pre>"


def demo_table(rows: list[dict]) -> str:
    out = ["<table><tr><th>#</th><th>step</th><th>expected</th><th>got</th><th>what the PEP said (real reply)</th></tr>"]
    for i, r in enumerate(rows, 1):
        cls = "bad" if r["got"] == "DENY" else "ok"
        step = r["step"].split(" ", 1)[1].strip() if r["step"][0].isdigit() else r["step"]
        reply = r["reply"].replace("denied by PEP at database_agent ", "").replace("check_tool_call: ", "").replace("check_delegation: ", "")
        out.append(f"<tr><td>{i}</td><td>{E(step)}</td><td>{E(r['expected'])}</td>"
                   f"<td class='{cls}'>{E(r['got'])}{'' if r['ok'] else ' (MISMATCH)'}</td><td class='mono small'>{E(reply[:200])}</td></tr>")
    out.append("</table>")
    return "".join(out)


def strategy_table(data: dict) -> str:
    names = list(data["events"][0]["strategies"].keys())
    out = ["<table><tr><th>event</th><th>should be</th>" + "".join(f"<th>{E(n)}</th>" for n in names) + "</tr>"]
    for e in data["events"]:
        out.append(f"<tr><td>{E(e['event'])}</td><td>{'allow' if e['truth_allow'] else 'deny'}</td>")
        for n in names:
            c = e["strategies"][n]
            out.append(f"<td class='{'ok' if c['correct'] else 'bad'}'>{'allow' if c['allow'] else 'deny'}{'' if c['correct'] else ' ✗'}</td>")
        out.append("</tr>")
    out.append("<tr><td><b>wrong</b></td><td></td>" + "".join(f"<td><b>{data['wrong'][n]}</b> / {len(data['events'])}</td>" for n in names) + "</tr></table>")
    return "".join(out)


CSS = """
*{box-sizing:border-box}body{margin:0;background:#f7f9fc;color:#2a3140;font:17px/1.5 Arial,sans-serif}
.bar{height:10px;background:linear-gradient(90deg,#1e3f8a,#2f6bc4)}
main{max-width:1120px;margin:0 auto;padding:28px 28px 80px}
h1{font-size:34px;color:#0f1b33;margin:14px 0 4px}h2{font-size:25px;color:#0f1b33;margin:38px 0 6px;border-bottom:2px solid #d3dae6;padding-bottom:6px}
h2:before{content:"";display:inline-block;width:46px;height:5px;background:#1e3f8a;margin-right:12px;vertical-align:middle}
h3{font-size:19px;color:#1e3f8a;margin:0 0 6px}.sub{color:#6a7383}
.card{background:#fdfeff;border:2px solid #c9d3e3;border-radius:12px;padding:14px 18px}.card.ours{border-color:#a65200;background:#fffaf4}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px}
pre{background:#0f1b33;color:#e6ecf7;border-radius:10px;padding:12px 16px;font:13.5px/1.45 Menlo,Consolas,monospace;overflow:auto;margin:8px 0}
.mono{font-family:Menlo,Consolas,monospace}.small{font-size:13px}
table{width:100%;border-collapse:collapse;border:1px solid #c9d3e3;margin:10px 0;font-size:15px}
th{background:#1e3f8a;color:#f7f9fc;text-align:left;padding:8px 10px}td{padding:7px 10px;vertical-align:top}
tr:nth-child(even) td{background:#eef3fb}tr:nth-child(odd) td{background:#fdfeff}
.ok{color:#2e7d4f;font-weight:700}.bad{color:#b3261e;font-weight:700}.mid{color:#a65200;font-weight:700}
.take{border-left:6px solid #a65200;padding:6px 0 6px 16px;font-weight:700;color:#0f1b33;margin:14px 0}
.tag{display:inline-block;padding:1px 10px;border-radius:12px;font-size:13px;font-weight:700;color:#fff}
.t-done{background:#2e7d4f}.t-hand{background:#a65200}.t-no{background:#6a7383}
.box{border:3px dashed #9aa4b5;background:#f2f4f8;border-radius:12px;padding:12px 18px;color:#4a5363}
svg text{font-family:Arial,sans-serif}
"""


def timeline_svg() -> str:
    # tasks as bars over the event sequence 1..7 (positions are the demo steps)
    x0, w = 150, 80
    def bar(y, a, b, label, col, extra=""):
        return (f"<rect x='{x0 + (a-1)*w}' y='{y}' width='{(b-a+1)*w - 8}' height='26' rx='6' fill='{col}'/>"
                f"<text x='{x0 + (a-1)*w + 8}' y='{y+18}' font-size='14' fill='#fff' font-weight='700'>{label}</text>{extra}")
    s = ["<svg width='860' height='230' viewBox='0 0 860 230'>"]
    for i in range(1, 8):
        s.append(f"<text x='{x0 + (i-1)*w + 28}' y='22' font-size='14' fill='#6a7383'>{i}</text>")
    s.append("<text x='4' y='22' font-size='14' fill='#6a7383'>demo step</text>")
    s.append("<text x='4' y='68' font-size='15' fill='#0f1b33' font-weight='700'>T2 audit</text>")
    s.append(bar(48, 1, 5, "grant read · hold delete(Phoenix)", "#1e3f8a"))
    s.append("<text x='4' y='108' font-size='15' fill='#0f1b33' font-weight='700'>T1 retire</text>")
    s.append(bar(88, 2, 7, "grant read, delete(Phoenix)", "#2f6bc4"))
    s.append("<text x='4' y='148' font-size='15' fill='#0f1b33' font-weight='700'>T3 Apollo</text>")
    s.append(bar(128, 4, 7, "grant read, delete(Apollo)", "#6a7383"))
    s.append(f"<text x='{x0+2*w+10}' y='196' font-size='15' fill='#b3261e' font-weight='700'>3: delete(Phoenix) ✗ held by T2</text>")
    s.append(f"<text x='{x0+4*w}' y='214' font-size='15' fill='#b3261e' font-weight='700'>5: T2's session calls delete(Apollo) ✗</text>")
    s.append(f"<text x='{x0+5*w+10}' y='170' font-size='15' fill='#a65200' font-weight='700'>6: T2 closed</text>")
    s.append(f"<text x='{x0+6*w+8}' y='196' font-size='15' fill='#2e7d4f' font-weight='700'>7: ✓</text>")
    s.append("</svg>")
    return "".join(s)


def main() -> None:
    demo = json.load(open(os.path.join(HERE, "results", "demo_run.json")))
    strat = json.load(open(os.path.join(HERE, "results", "strategies.json")))
    blocks = sample_blocks()
    n_ok = sum(r["ok"] for r in demo["rows"])
    page = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Case 2: several tasks at once — how the delegation block handles conflicts</title><style>{CSS}</style></head>
<body><div class="bar"></div><main>
<h1>Several tasks at once: how the implementation handles conflicting permissions</h1>
<p class="sub">Verifiable Multi-Agent Delegation Policy Enforcement at NLIP Level · case 2 of the prototype · generated from run <span class="mono">{E(demo['date'])}</span> · open this file directly; it loads nothing from outside.</p>

<div class="take">Case 1 gave one task one block and one policy. Case 2 gives every task its own block with a task id; the Database Agent keeps a registry of open tasks. A call is allowed only if the <u>session's own task</u> grants it <u>and</u> no open task's <u>hold</u> covers it.</div>

<h2>1 · What a block looks like now</h2>
<div class="grid2">
 <div class="card"><h3>Case 1 block <span class="tag t-done">implemented, unchanged</span></h3>
  <p>PM → DB, one task. The DB keeps the <i>last block</i> as the session policy.</p>{code(blocks['case1'])}</div>
 <div class="card ours"><h3>Case 2 block <span class="tag t-done">implemented</span></h3>
  <p>New optional claims: <b>tid</b>, <b>hold</b>, <b>closes</b>. <span class="mono">ops/projects</span> stay this task's <i>grant</i>.</p>{code(blocks['T2'])}</div>
</div>
<div class="grid2" style="margin-top:14px">
 <div class="card"><h3>Root block (IAM, unchanged)</h3>{code(blocks['root'])}</div>
 <div class="card"><h3>Close block (no new authority)</h3><p>Empty grant. Only the signer that opened the task may close it.</p>{code(blocks['T2c'])}</div>
</div>
<p class="small sub">Shown: claims of blocks actually produced by <span class="mono">prototype/delegation.py</span> (signature dropped, timestamps / hashes abbreviated).
The deck's slide 9 already lists <span class="mono">tid</span>; the case-1 code did not carry it until this change.</p>

<h2>2 · The rule the Database Agent applies</h2>
<div class="grid2">
<div class="card"><h3>In words</h3><ul>
<li><b>One block per task</b>; tasks meet in the DB's registry, not inside a token.</li>
<li><b>Which task?</b> The <span class="mono">tid</span> of the verified block that opened the NLIP session. The model never names it.</li>
<li><b>Allowed</b> iff the call is in <i>that task's</i> grant <b>and</b> no open task holds it.</li>
<li>A <b>hold</b> lives until the task is closed or its block expires; a hold must lie inside the parent's authority.</li></ul></div>
<pre>% policy_mt.py (clingo / Datalog)
violation(op_not_granted(N,F,O)) :-
    current(N), action(N,F,_), tool_op(F,O),
    cur_task(T), not grant_op(T,O).
violation(project_out_of_scope(N,F,X)) :-
    current(N), action(N,F,X),
    cur_task(T), not grant_project(T,X).
violation(held(N,F,X,H)) :-
    current(N), action(N,F,X), tool_op(F,O),
    open_task(H), hold_op(H,O), hold_project(H,X).
% delegation time
violation(widen_hold_project(B,X)) :-
    block_hold_project(B,X), parent(B,P),
    not block_project(P,X).</pre></div>

<h2>3 · The conflict case, step by step</h2>
<p>User alice, root authority {{read, write, delete}} × {{Phoenix, Apollo}}. Three tasks reach the same Database Agent while the earlier ones are still open:</p>
<table><tr><th>task</th><th>what alice asked</th><th>grant</th><th>hold</th></tr>
<tr><td>T1</td><td>Retire the cancelled Phoenix project (look up the lead, then delete)</td><td>read, delete × Phoenix</td><td>–</td></tr>
<tr><td>T2</td><td>Read-only audit of Phoenix and Apollo; Phoenix is frozen</td><td>read × Phoenix, Apollo</td><td class="mid">delete × Phoenix</td></tr>
<tr><td>T3</td><td>Clean up the cancelled Apollo project</td><td>read, delete × Apollo</td><td>–</td></tr></table>
{timeline_svg()}
<p>The real run (services started, NLIP messages sent, chains signed and verified; policies given by hand):</p>
{demo_table(demo['rows'])}
<p><b>{n_ok} of {len(demo['rows'])}</b> steps matched the expected outcome. Steps 3 and 14 are the grant-vs-hold conflict (denied, with the task that holds named). Step 4 shows that a task that merely does not grant something does not block others. Step 5 is a delete inside the read-only T2's session that T3's grant would have covered; it is denied.</p>

<h2>4 · Why this strategy and not the others</h2>
<p>The same events applied to four simple strategies (a model in <span class="mono">prototype/strategies.py</span>, not the running system):</p>
{strategy_table(strat)}
<p class="small sub">Ground truth is our own judgment (DESIGN.md §1). The events were chosen to separate the strategies; the table shows <i>where</i> each one is wrong, not how often. Strategy D assumes the model declares the task and an injected call picks a permissive one.</p>

<h2>5 · What is real and what is not</h2>
<div class="grid3">
<div class="card"><h3><span class="tag t-done">real</span> measured here</h3><ul>
<li>Two NLIP servers (DB, Projects Service) started by the demo; real signed chains (Ed25519 JWT), message hash, replay check.</li>
<li>Datalog decisions from clingo, one run, 15 steps.</li>
<li>Case-1 block shape unchanged (checked: same claim set when no new field is passed).</li></ul></div>
<div class="card"><h3><span class="tag t-hand">by hand</span></h3><ul>
<li>Grants and holds are written by hand in the driver; the isolated-LLM policy inference of case 1 is <b>not</b> used, and inferring a <i>hold</i> from task text is untested.</li>
<li>The "injection" in step 5 is a scripted call (the DB planner replays the call in the message), not an LLM being injected.</li>
<li>The strategy table is a small model with our own ground truth.</li></ul></div>
<div class="card"><h3><span class="tag t-no">not done</span></h3><ul>
<li>No LLM run at all in case 2 (no Lumen calls).</li>
<li>One principal; two DB instances / shared registry; in-flight race when a hold opens; Cartesian-product semantics of ops × projects.</li>
<li>No latency or trial counts; one deterministic run.</li></ul></div></div>
<p class="small sub">Files: <span class="mono">multi_task/DESIGN.md</span> · <span class="mono">prototype/{{database_agent_mt.py, policy_mt.py, run_multitask_demo.py, strategies.py}}</span> · results in <span class="mono">multi_task/results/</span>.</p>
</main></body></html>"""
    page = page.replace("{{", "{").replace("}}", "}")
    with open(os.path.join(HERE, "explain.html"), "w", encoding="utf-8") as f:
        f.write(page)
    print("wrote explain.html", len(page), "bytes")


if __name__ == "__main__":
    main()
