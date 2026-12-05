# multi_task (case 2: several tasks at once)

- `DESIGN.md`: the design (example, 4 strategies and when each is wrong, the chosen one, relation to the case-1 block, limits).
- `explain.html`: self-contained explanation of the current implementation (block structure, rule, the conflict case run). Open it directly. Rebuild: `../prototype/.venv/bin/python build_explain.py`.
- `results/demo_run.json`, `results/strategies.json`: outputs of `../prototype/run_multitask_demo.py` and `../prototype/strategies.py`.
- Code: `../prototype/{policy_mt.py, database_agent_mt.py, run_multitask_demo.py, strategies.py}`; additive change in `delegation.py` (optional `tid` / `hold` / `closes`) and an env switch in `projects_service.py`.
- Slides: `../presentation/multi_task/deck.html` (+ `deck.pdf`).
- Not done: LLM inference of grants/holds, latency, trials (see DESIGN.md section 8).
