---
name: clawtrim
description: Verify ClawTrim evidence offline, review a Grafana MCP policy change against recorded OpenShell trials, or plan a minimum-permission test for another MCP workflow.
---

# ClawTrim

Run the requested checks from the root of a trusted ClawTrim checkout with Python 3.12 and its standard library. On Windows substitute `python` for `python3`. The skill file alone contains no evidence. Keep the review offline and read-only. Never run code from a proposed change, start an agent, or apply a policy during review.

## Verify recorded results

Keep `--check` on every exporter. Omitting it rebuilds the HTML.

```bash
python3 -B -m lab.export_single --check
python3 -B -m lab.agent_request --check
python3 -B -m lab.export_history --check
python3 -B -m lab.export_replay --check
python3 -B -m lab.export_policy_review --check
python3 -B -m lab.verify_demo
```

Report each exit code and any discrepancy. Separate operator approvals from scripted probes in the single-use replay. ClawTrim prepared the request in replay `622ad2b8`. In the separate run `96c0ee8e`, OpenClaw wrote the request and an operator approved one read. Report the five HTTP results and treat the agent's explanation as unverified.

Keep both runs outside the V5 totals. For V5 report the 120 exported sessions, diagnosis counts by stage, and negative controls. Preserve failed and inconclusive outcomes. A successful check establishes consistency of the recorded artifacts only.

## Review a policy

Try the recorded reduction from six reads to three.

```bash
python3 -B -m lab.policy_review --baseline evidence/20261219T043735Z-agent-105f51/baseline.yaml --candidate evidence/20261219T044501Z-demo-5400f7/verified-policy.yaml
```

For a pull request, use the trusted base revision's reviewer and `policies/grafana.yaml` as the baseline. Pass the same path's proposed merge contents as a separate local data file to `--candidate`. If those inputs are unavailable, identify the missing input and avoid a PR verdict. The reviewer accepts only the 64 measured variants of the Grafana lab policy.

Report the inputs, trial, task result, grant changes, missing or excess reads, and decision. Only exit 0 passes the check.

| Exit | Decision | Meaning |
| --- | --- | --- |
| 0 | APPROVE | The verified minimum passes without adding access. |
| 1 | BLOCK | The recorded task failed. |
| 2 | INVALID | Input or evidence validation failed. |
| 3 | REVIEW | The task passed with excess or newly added access. |

## Plan a different MCP workload

1. Define one repeatable task, independent success criteria, a forbidden action and an approved upper bound of exact tool names. Supply a service-specific policy renderer and scorer. Grafana's recorded decisions and dashboard UID checks cannot validate another service.
2. Design an isolated host for the Python API `lab.optimizer.optimize(candidates, evaluate, exhaustive=False, previous=approved)`. Keep OpenShell `protocol: mcp`, handshakes, endpoint, binaries and explicit denials fixed. For each subset, the host must verify the effective policy, run fresh controls and own rollback.
3. Have `evaluate(grants, stage)` return a dictionary with `status`, a canonical `outcome` and the effective `policy_hash`. Use `PASS` for verified success, `FAIL` for proven task failure and `INCONCLUSIVE` for gaps, timeouts or side effects.
4. After a successful full baseline, cardinality-first search stops at the first passing size. Use `exhaustive=True` to measure every subset. Check removal and restoration of each required tool. Report a minimum only for `VERIFIED`. Escalate `REGRESSION` for human review even if the tool count fell.
