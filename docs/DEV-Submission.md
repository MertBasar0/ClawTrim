*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

**OpenClaw had 53.7 seconds left on a 90-second grant. Why did its second read get a 403?**

I approved one history read for one dashboard. **NVIDIA OpenShell** still allowed the MCP tool, but it required the client to go through **ClawTrim**. My relay checked the dashboard ID and spent the grant on the first read. The clock was still running when the agent tried again.

**Could a client in the same sandbox skip ClawTrim and reach the MCP server directly?**

[**Play the permission challenge**](https://mertbasar0.github.io/ClawTrim/single.html#challenge) · [**Watch the 19.5-second silent demo**](https://mertbasar0.github.io/ClawTrim/#short)

[![A test client tries the direct MCP route. NVIDIA OpenShell blocks TCP before HTTP. The two network audits show one approved read each.](https://mertbasar0.github.io/ClawTrim/ClawTrim-NVIDIA-OpenShell-EN.gif)](https://mertbasar0.github.io/ClawTrim/#short)

In two separate runs with scripted approval, **OpenShell blocked all eight direct TCP connections** from my test client. OpenClaw still completed one approved read per run through ClawTrim. The game lets you predict four decisions and inspect the recorded calls behind each answer.

[**Replay the OpenShell network audit**](https://mertbasar0.github.io/ClawTrim/single.html#network) · [Compare permission decisions](https://mertbasar0.github.io/ClawTrim/single.html#operator) · [Watch the 101-second film](https://mertbasar0.github.io/ClawTrim/#single) · [Source code](https://github.com/MertBasar0/ClawTrim)

I built ClawTrim to answer a question I kept running into with MCP permissions. How do I give an agent enough access to do its daily work and still let a human approve an occasional exception?

My test case was an on-call agent. It needed to find panels with missing data sources every day. To explain one rollout, it also needed the last two revisions of a dashboard. I wanted history access to end as soon as the agent used it.

![OpenClaw runs a sandboxed MCP client. NVIDIA OpenShell controls its route and tool calls. ClawTrim consumes one approved use, and a host verifier checks Grafana directly.](https://mertbasar0.github.io/ClawTrim/ClawTrim-Architecture.png)

## How it works

### Find the smallest working policy

In my lab, listing data sources and creating a folder both used `POST /mcp` and JSON-RPC `tools/call`. OpenShell read the tool name inside each request. That let me change one permission at a time without changing the client or restarting the sandbox.

I tested [all 64 subsets of six read tools](https://github.com/MertBasar0/ClawTrim/blob/main/evidence/20261219T043735Z-agent-105f51/summary.json) against synthetic dashboards in Grafana 13.4.0 with mcp-grafana 2.7.0. A host process independently checked the answers through Grafana’s REST API.

Eight policies passed. All 22 sets with fewer than three tools failed. OpenClaw needed to find dashboards, read panel queries and list data sources. Removing any one of those three broke the task. Restoring it fixed the task.

I [tried each discarded tool four times](https://mertbasar0.github.io/ClawTrim/replay.html), alternating full and trimmed access. Each sequence was **200 → 403 → 200 → 403**. Grafana’s counters rose only on the two allowed attempts.

### Catch a regression before merge

[Try policy 29](https://mertbasar0.github.io/ClawTrim/policy-review.html#29). Swap `list_datasources` for `list_dashboard_versions`. The agent still has three tools, but it can no longer check which data sources exist. Select **Optimize permissions**, then **One extra**.

In [one GitHub pull request](https://github.com/MertBasar0/ClawTrim/pull/1), the swap produced **BLOCK**. Restoring inventory while keeping history produced **REVIEW**. Removing the extra read produced **APPROVE**. The base revision’s [reviewer](https://github.com/MertBasar0/ClawTrim/blob/main/docs/Policy-Review.md) uses recorded OpenShell trials. It never applies the proposal.

### Spend one approved read

My [first timed grant](https://mertbasar0.github.io/ClawTrim/history.html#request) allowed history reads on every dashboard the sandbox could see. For the single-use experiment, OpenShell constrained the MCP client to a relay and blocked the direct route to the upstream server. Under a lock, the relay checked the deadline and dashboard ID and consumed the use before forwarding.

In the 101-second film, ClawTrim prepared the request after OpenClaw reported incomplete data. [At 00:16, I chose Allow once](https://mertbasar0.github.io/ClawTrim/#allow-once).

Four calls returned 403. Which layer stopped each one? The [interactive replay](https://mertbasar0.github.io/ClawTrim/single.html#operator) opens on all five calls from run `622ad2b8`. **Not reached** means OpenShell stopped the call before ClawTrim saw it. Select **Inspect trace** to check the timestamps, policy hashes and Grafana counters.

| Attempt | NVIDIA OpenShell | ClawTrim | Grafana GETs | HTTP |
| --- | --- | --- | ---: | ---: |
| Before approval | Deny | Not reached | 0 | 403 |
| Other dashboard | Allow | Deny · Wrong ID | 0 | 403 |
| Approved read | Allow | Allow | 1 | 200 |
| [Repeat read](https://mertbasar0.github.io/ClawTrim/#retry) | Allow | Deny · Grant used | 0 | 403 |
| After rollback | Deny | Not reached | 0 | 403 |

Both revisions matched Grafana. Five write probes returned 403. The host confirmed the original policy hash **1.17 seconds after rollback began**. The gate recorded 53.7 seconds left at the retry. The replay shows 52.7 seconds after the accompanying write check. [Inspect the calls](https://github.com/MertBasar0/ClawTrim/blob/main/docs/single-use-checks.csv).

The guarantee is **at most one forwarded call**. A process sharing the sandbox could spend the grant, and a failed upstream request can consume it.

### Let the agent ask

In [a later operator run](https://github.com/MertBasar0/ClawTrim/blob/main/docs/agent-request.json), OpenClaw wrote the request itself. I prescribed the shell command. My prompt asked for the tool name without giving it away. OpenClaw took `list_dashboard_versions` from the denial, identified the dashboard and wrote this reason.

> Need to retrieve the two latest revisions of the Grafana dashboard to explain the rollout.

![The operator sees the agent’s unverified reason and the host’s limits before deciding.](https://mertbasar0.github.io/ClawTrim/ClawTrim-Agent-Request.png)

ClawTrim checked the tool and dashboard against the denied call. The host set the limits. I approved one read in the console. The reason remained unverified.

In [five separate fixed-seed trials](https://github.com/MertBasar0/ClawTrim/blob/main/docs/SINGLE-USE.md#fixed-prompt-trials) with scripted approval, all five requests passed validation. Four tasks completed. One was interrupted and remains inconclusive.

### What happens if the launcher disappears?

That interruption exposed a cleanup problem. I moved cleanup into a separate Linux session and tested the same failure point with the grant still unused.

I ran [four new tests with scripted approval](https://github.com/MertBasar0/ClawTrim/blob/main/docs/RECOVERY.md). After SIGTERM and SIGKILL, the watchdog confirmed the original OpenShell policy hash **1.18 and 1.19 seconds** after rollback began. When I also stopped the gateway, the relay recorded an unused grant and Docker removed the temporary resources. **Policy restoration was unverified** because the gateway could no longer confirm it. The uninterrupted control completed both diagnoses and forwarded one read.

[Race two requests](https://mertbasar0.github.io/ClawTrim/single.html#concurrent) or inspect the operator-approved cases where [the agent exited](https://mertbasar0.github.io/ClawTrim/single.html#operator-exit) or [the deadline passed](https://mertbasar0.github.io/ClawTrim/single.html#operator-expired) before use.

## Demo

| Film | What to inspect |
| --- | --- |
| [Network challenge · 19.5 s](https://mertbasar0.github.io/ClawTrim/#short) | [Play all four cases](https://mertbasar0.github.io/ClawTrim/single.html#challenge) or inspect the direct connection after use in [run 1](https://mertbasar0.github.io/ClawTrim/single.html#network/spent/1) and [run 2](https://mertbasar0.github.io/ClawTrim/single.html#network/spent/2) |
| [One dashboard, one read · 101 s](https://mertbasar0.github.io/ClawTrim/#single) | [The retry at 00:40](https://mertbasar0.github.io/ClawTrim/#retry) and [five timed-grant failure tests](https://mertbasar0.github.io/ClawTrim/#failures) |
| [Timed access · 73 s](https://mertbasar0.github.io/ClawTrim/#access) | [Policy restoration](https://mertbasar0.github.io/ClawTrim/history.html#revoke) |
| [120 OpenClaw sessions · 100 s](https://mertbasar0.github.io/ClawTrim/#v5) | [OpenShell decisions at 00:54](https://mertbasar0.github.io/ClawTrim/#openshell) or [individual sessions](https://mertbasar0.github.io/ClawTrim/ClawTrim-V5-Demo.html) |

The 101-second film below shows my approval and the retry. The films compress waits and illustrate clicks. [Run the console locally](https://github.com/MertBasar0/ClawTrim/blob/main/docs/SINGLE-USE.md#run-locally) to make a real decision.

{% embed https://www.youtube.com/watch?v=V89pQMqDukU %}

### Did the agent still get the diagnosis right?

I evaluated the standing permissions separately in **120 OpenClaw sessions** across 20 scenarios, two seeds and three groups of 40.

| Reads | Exact first answers | After filtering | Final V5 |
| --- | ---: | ---: | ---: |
| 6 full | 24/40 | 37/40 | 37/40 |
| 3 trimmed | 26/40 | 38/40 | **40/40** |

Both groups saw identical observations for each scenario and seed. A deterministic filter removed unsupported findings. When a valid answer still missed something, OpenClaw could review the same observations once with tools disabled.

The full group includes two failures and one inconclusive result. H07 missed a panel, G10 returned malformed JSON and G08 had no recorded review response. Two seeds cannot establish that fewer permissions improve model accuracy. The third group tested denials.

## Track

**Workshop Wonders.** A platform engineer can measure which tools a task needs, review changes in CI and approve a bounded exception. The [optimizer](https://github.com/MertBasar0/ClawTrim/blob/main/lab/optimizer.py) accepts tool names and an evaluation function. Another MCP service needs its own client, policy, resource checks and independent scoring.

## North Pole Security: NVIDIA OpenShell Award

**I'm entering the North Pole Security Award for Best Implementation of NVIDIA OpenShell.**

### Could the sandbox reach the MCP server directly?

The retry got a 403 from ClawTrim. I also wanted to know what would happen if a client in the same sandbox connected straight to the MCP server while the temporary policy was still active.

In [two separate runs with scripted approval](https://mertbasar0.github.io/ClawTrim/single.html#network), OpenClaw made the dashboard requests through the relay. My test harness tried a direct MCP connection from the same sandbox before approval, while the read was available, after it was spent and after rollback.

**NVIDIA OpenShell blocked all eight connections at the TCP layer.** None produced an HTTP response. The lab host reached the same server immediately before and after each attempt, passing all 16 checks. Exactly one approved history read reached Grafana per run.

| Seconds from grant timer start | Run 1 | Run 2 |
| --- | ---: | ---: |
| Direct connection blocked with one read left | 1.595 | 1.586 |
| ClawTrim consumed the read | 24.028 | 25.101 |
| Direct connection blocked after use | 26.587 | 27.669 |
| Rollback began | 38.325 | 40.365 |

OpenShell blocked the direct connection after use **11.74 s before rollback in Run 1 and 12.70 s before rollback in Run 2**. I checked the active policy hash on both sides of each probe. The same temporary policy was in force before and after the approved read. Select **After use**, then **Inspect trace** to check the times and hashes against the [recorded network decisions](https://github.com/MertBasar0/ClawTrim/blob/main/docs/network-audit.json). These checks cover the tested MCP endpoint.

### Which tool calls did OpenShell allow?

OpenShell’s `l7-mcp` engine matched the tool name. The policy required Landlock and restricted network access to the Python client path `/usr/local/bin/python3.12`. These are the tool rules from the [verified policy](https://github.com/MertBasar0/ClawTrim/blob/main/evidence/20261219T044501Z-demo-5400f7/verified-policy.yaml), with discovery and initialization omitted.

```yaml
rules:
  - allow: {method: tools/call, tool: get_dashboard_panel_queries}
  - allow: {method: tools/call, tool: list_datasources}
  - allow: {method: tools/call, tool: search_dashboards}
deny_rules:
  - {method: tools/call, tool: create_folder}
```

A host control confirmed Grafana could create folders. In [one sandbox session](https://github.com/MertBasar0/ClawTrim/blob/main/evidence/20261219T044501Z-demo-5400f7/demo-A-verification.json), OpenClaw found all three broken panels while OpenShell blocked `create_folder`.

In the **40 negative controls**, I removed one required read per session. Here is H03 with seed 7. All three requests used the same endpoint.

| Supervisor time, UTC | Tool | Result |
| --- | --- | --- |
| 07:27:34.012 | `search_dashboards` | Allowed |
| 07:27:34.024 | `get_dashboard_panel_queries` | Denied, HTTP 403 |
| 07:27:34.033 | `list_datasources` | Allowed |

Nine milliseconds after the denial, OpenShell allowed another tool. All 40 controls produced the expected 403, an incomplete report and unchanged monitored Grafana state. [Inspect all 444 decisions](https://github.com/MertBasar0/ClawTrim/blob/main/docs/openshell-decisions.csv) across the 120 sessions.

### OpenShell feedback

Live reload let me test one change at a time. Correlating decisions took more work. In H03 the gateway showed version 947 while the denial logged `policy_version=19`. I matched the active policy hash to the supervisor’s `CONFIG:LOADED` event. Including that hash on each decision would simplify audits.

## Setup

Open the [interactive replay](https://mertbasar0.github.io/ClawTrim/single.html#operator) and select **Verify evidence**. For the full offline check, use Python 3.12 and its standard library. On Windows use `python` in place of `python3`.

```bash
git clone https://github.com/MertBasar0/ClawTrim.git
cd ClawTrim
git switch --detach origin/main
git rev-parse HEAD
python3 -B -m lab.verify_submission
```

The command checks the files and the exported recovery summary, rebuilds the replays in memory and recomputes the V5 scores.

To check just the interactive access replay, run `python3 -B -m lab.export_single --check`. It validates six extracts across nine runs, including both network audits. The private logs stay on the lab host. The [OpenClaw skill](https://github.com/MertBasar0/ClawTrim/blob/main/skills/clawtrim/SKILL.md) explains the individual checks. The frozen sessions ran without it.

## Agent Session

Two H03 dashboards had a panel named **Track 10**. OpenClaw first blamed Rail east. Its panel used `ct-north`, which existed. The filter discarded that claim and kept three supported findings.

On its one tool-free review, OpenClaw found `ct-north-1` on **Rail west**. All four findings now matched the independent snapshot. The agent saw neither the answer key nor the expected count. This was one of two recoveries that took the trimmed group from 38 to 40 exact diagnoses.

### Credits and disclosure

I built ClawTrim for this challenge with [OpenClaw](https://docs.openclaw.ai/gateway/openshell), [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell), [Grafana](https://grafana.com/) and [Grafana MCP](https://github.com/grafana/mcp-grafana). OpenAI’s `gpt-oss:20b` ran locally through Ollama. No paid service is required.

I directed the project. OpenAI Codex drafted this article and helped with implementation, testing and the demo. The short demo is silent. The three longer films use synthetic Kokoro narration and original music. [Full credits, versions and asset notices](https://github.com/MertBasar0/ClawTrim/blob/main/docs/CREDITS.md).
