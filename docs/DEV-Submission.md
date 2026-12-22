*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

**The clock showed 52.7 seconds left. My OpenClaw agent tried to read the same dashboard again and got a 403.** NVIDIA OpenShell allowed the history tool at that moment. So what stopped the request?

[**Watch the 101-second demo**](https://mertbasar0.github.io/ClawTrim/#single) · [**Try the interactive replay**](https://mertbasar0.github.io/ClawTrim/single.html) · [Source code](https://github.com/MertBasar0/ClawTrim)

[![One dashboard. One read. ClawTrim with NVIDIA OpenShell. Watch the operator approval and five separate failure tests.](https://mertbasar0.github.io/ClawTrim/ClawTrim-OpenShell-Single-Use-EN-Cover.png)](https://mertbasar0.github.io/ClawTrim/#single)

I built **ClawTrim** to find the smallest set of Grafana reads an on-call agent needs. I compared the policies and negative controls across 120 OpenClaw sessions. Then I gave the agent a second job. It had to tell me what changed on one rollout dashboard. I wanted to approve exactly one look at its history.

### One dashboard. One read.

[At 00:16, I chose **Allow once**](https://mertbasar0.github.io/ClawTrim/#allow-once). The 90-second limit set a deadline. The dashboard ID and the single use set two more limits.

**NVIDIA OpenShell** enforced the MCP tool policy and blocked a direct connection to the upstream server. The permitted route went through ClawTrim. Its relay checked the dashboard ID and consumed the grant before forwarding the call.

| Attempt in the same session | OpenShell tool decision | ClawTrim | HTTP | Grafana GETs |
| --- | --- | --- | ---: | ---: |
| Before approval | Deny | — | 403 | 0 |
| Different dashboard | Allow | Wrong ID | 403 | 0 |
| Approved dashboard | Allow | One use consumed | 200 | 1 |
| [Retry with time left](https://mertbasar0.github.io/ClawTrim/#retry) | Allow | Already spent | 403 | 0 |
| After rollback | Deny | — | 403 | 0 |

In the [interactive replay](https://mertbasar0.github.io/ClawTrim/single.html#operator), select **Other ID**, **Read** and **Retry**. Watch **Reads left** stay at one after the wrong dashboard and fall to zero on the right one. Both reported revisions matched Grafana. All five separate write tests were blocked. Rollback started 37.73 seconds into the budget and the original policy hash was back **1.17 seconds later**.

The guarantee is at most one forwarded history call in this isolated sandbox. Another process sharing the sandbox could spend that use. [Inspect the measured calls](https://github.com/MertBasar0/ClawTrim/blob/82e209e60688b3cc81a7d62a82c86eeb94d8109a/docs/single-use-checks.csv) or [run the console locally](https://github.com/MertBasar0/ClawTrim/blob/82e209e60688b3cc81a7d62a82c86eeb94d8109a/docs/SINGLE-USE.md).

### What if the task fails?

[Watch the five failure tests](https://mertbasar0.github.io/ClawTrim/#failures) or open any case directly. I used a separate scripted MCP client to exercise the timed tool grant. A [refusal](https://mertbasar0.github.io/ClawTrim/single.html#declined) and a [late approval](https://mertbasar0.github.io/ClawTrim/single.html#timeout) left the policy unchanged. A [task error](https://mertbasar0.github.io/ClawTrim/single.html#task-error), [expiry](https://mertbasar0.github.io/ClawTrim/single.html#expired) and [loss of the owner process](https://mertbasar0.github.io/ClawTrim/single.html#owner-lost) each triggered rollback. **OpenShell blocked all five final reads. Zero reached Grafana.**

The [new film](https://github.com/MertBasar0/ClawTrim/blob/82e209e60688b3cc81a7d62a82c86eeb94d8109a/docs/Single-Use-Film.md) compresses the recorded timings and illustrates the operator click. These runs are separate from the 120-session study.

### Earlier demo · A timed grant across dashboards

[**Watch the 73-second demo**](https://mertbasar0.github.io/ClawTrim/#access) · [Replay the dashboard](https://mertbasar0.github.io/ClawTrim/history.html)

[![ClawTrim and NVIDIA OpenShell. Human approval, automatic revocation and a fresh denial after the task ends.](https://mertbasar0.github.io/ClawTrim/ClawTrim-OpenShell-Temporary-Access-EN-Cover.png)](https://mertbasar0.github.io/ClawTrim/#access)

In the earlier experiment I granted the history tool across all dashboards visible to the sandbox. That gave me a baseline for the narrower grant above.

[Start at the permission request](https://mertbasar0.github.io/ClawTrim/history.html#request). Select **Approval**, **Read**, **Revoke** and **Check** to follow the recorded operator decision. For a real approval or refusal, [run the live console locally](https://github.com/MertBasar0/ClawTrim/blob/82e209e60688b3cc81a7d62a82c86eeb94d8109a/docs/HISTORY.md).

| OpenShell policy | History call | Grafana history GETs | Write probe |
| --- | --- | ---: | --- |
| v22 · Before approval | 403 | 0 | 403 |
| v23 · Operator approved | 200 | 1 | 403 |
| v24 · Access revoked | 403 | 0 | 403 |

The operator approved a 90-second window. The agent found the canary rollout and the promotion to all regions. ClawTrim verified both revisions against Grafana and started rollback **16.71 seconds** into the window. **1.16 seconds later**, the active policy matched the original SHA-256 hash.

The agent still had the answer in its context, so I made it call the tool again. OpenShell blocked that fresh read. A separate `create_folder` probe stayed blocked throughout, and the original diagnosis still found the same three issues. [Compare the OpenShell decisions and hashes](https://github.com/MertBasar0/ClawTrim/blob/82e209e60688b3cc81a7d62a82c86eeb94d8109a/docs/temporary-access.csv).

The film replays this operator-approved run with edited timing and an illustrated pointer. I kept it separate from the [**100-second film about 120 OpenClaw sessions**](https://mertbasar0.github.io/ClawTrim/#v5) and the [interactive session explorer](https://mertbasar0.github.io/ClawTrim/ClawTrim-V5-Demo.html).

### Would you approve this change?

[**Try the interactive policy lab**](https://mertbasar0.github.io/ClawTrim/policy-review.html#29). Both policies grant three reads. Trial 29 trades `list_datasources` for `list_dashboard_versions`. OpenShell denied the inventory call. Select **Optimize permissions**. The count stays at three, but all three findings return. Now select **One extra**. The task still passes. Would you grant that fourth read?

I tested all three proposals in [one real pull request](https://github.com/MertBasar0/ClawTrim/pull/1). GitHub Actions checked each proposed YAML against the base revision using the recorded NVIDIA OpenShell decisions.

| Proposed change | Grafana task | GitHub Actions |
| --- | --- | --- |
| Swap one read | Failed | [BLOCK](https://github.com/MertBasar0/ClawTrim/actions/runs/50740827216) |
| Restore inventory and keep the extra read | Passed | [REVIEW](https://github.com/MertBasar0/ClawTrim/actions/runs/50740907283) |
| Remove the extra read | Passed | [APPROVE](https://github.com/MertBasar0/ClawTrim/actions/runs/50741032077) |

The first two checks failed as intended. Only the verified minimum passed both checks. The [policy reviewer](https://github.com/MertBasar0/ClawTrim/blob/c40e5c48325b9a4fe09f24441843e3379402fefd/docs/Policy-Review.md) works offline with the 64 recorded tool sets. It starts no model and applies no policy.

## How it works

OpenClaw runs the agent loop with a local model. It uses sandboxed `exec` to run a prescribed Python client. The client searches dashboards, reads panel queries and lists data sources. OpenClaw compares the references against the inventory. A separate host check builds the answer key from the Grafana REST API.

I used a repeatable workload to test each permission subset against a live MCP server. NVIDIA OpenShell enforced the selected tool names. [Eight subsets passed, 56 were denied](https://github.com/MertBasar0/ClawTrim/blob/e48ae4df881de443e5f0911ab7299658af3037d8/evidence/20261219T043735Z-agent-105f51/summary.json). All 22 sets with fewer than three tools failed.

I also tested the three discarded reads directly. Each worked with full access, returned 403 after trimming, worked after restoration and returned 403 when trimmed again. The corresponding Grafana request counters rose only on the allowed attempts. [Replay the comparison](https://mertbasar0.github.io/ClawTrim/replay.html) and choose **Compare access**.

## Demo

[Play the single-use demo](https://mertbasar0.github.io/ClawTrim/#single) · [Inspect the retry](https://mertbasar0.github.io/ClawTrim/#retry) · [Verify the recordings](https://mertbasar0.github.io/ClawTrim/#verify)

### The earlier timed grant

[Watch human approval at 00:20](https://mertbasar0.github.io/ClawTrim/#approval) · [See automatic rollback at 00:46](https://mertbasar0.github.io/ClawTrim/#revocation) · [Read the transcript](https://github.com/MertBasar0/ClawTrim/blob/82e209e60688b3cc81a7d62a82c86eeb94d8109a/docs/Temporary-Access.md)

### The 120-session evaluation

[![ClawTrim V5 with NVIDIA OpenShell. Half the permissions and 40 of 40 final diagnoses verified.](https://mertbasar0.github.io/ClawTrim/ClawTrim-V5-OpenShell-Cover.png)](https://mertbasar0.github.io/ClawTrim/#v5)

[Play the 120-session film](https://mertbasar0.github.io/ClawTrim/#v5) · [Jump to the OpenShell decisions at 00:54](https://mertbasar0.github.io/ClawTrim/#openshell) · [Download the MP4](https://mertbasar0.github.io/ClawTrim/ClawTrim-V5-OpenShell-EN.mp4)

The film replays recorded sessions on synthetic dashboards in an isolated lab. I used 20 scenarios, two model seeds and three groups of 40 sessions. The earlier search and folder-write test are separate.

| Read tools | Exact first answers | After filtering | Final V5 |
| --- | --- | --- | --- |
| 6 full | 24/40 | 37/40 | 37/40 |
| 3 trimmed | 26/40 | 38/40 | **40/40** |

The two diagnostic groups received identical observations for each scenario and seed. The filter removed unsupported claims. When a valid answer still missed something, OpenClaw could review the same evidence once with tools disabled.

The full policy had two failures and one inconclusive result. H07 missed a panel, G10 returned malformed JSON and G08 had no recorded review response. All three count in the denominator. Two seeds cannot tell us whether fewer permissions improve model accuracy.

## Track

**Workshop Wonders.** A platform engineer can inspect the smallest passing policy, reproduce the failure when a required permission disappears and see exactly which calls reached Grafana.

## North Pole Security: NVIDIA OpenShell Award

**I'm entering the North Pole Security Award for Best Implementation of NVIDIA OpenShell.**

For the single-use run, OpenShell enforced both the tool list and the network route to the relay. In the 120-session study, I also checked whether the agent could still diagnose a dashboard after losing a required read.

**40 of the 120 sessions** were negative controls. I removed one required read at a time. Here is the H03 control with seed 7. The OpenShell supervisor matched the MCP tool name at layer 7.

| UTC | Tool on POST /mcp | Result |
| --- | --- | --- |
| 07:27:34.012 | `search_dashboards` | Allowed |
| 07:27:34.024 | `get_dashboard_panel_queries` | Denied, HTTP 403 |
| 07:27:34.033 | `list_datasources` | Allowed |

With all three reads, the panel query had succeeded. Without it, OpenClaw returned `{"error":"incomplete"}`. In all 40 controls the host confirmed the expected denial, client HTTP 403, the other observation, unchanged monitored Grafana state and an incomplete report. **All 40 tasks failed as intended.** OpenShell still allowed 84 other calls in those sessions.

[Inspect all 444 tool decisions](https://github.com/MertBasar0/ClawTrim/blob/e48ae4df881de443e5f0911ab7299658af3037d8/docs/openshell-decisions.csv) across the 120 sessions. The timestamps come from the supervisor. The HTTP errors come from the client.

I tested an actual write separately. A host control verified the server could create a folder. Inside the sandbox, OpenClaw found all three broken panels and OpenShell denied `create_folder` in that same session. [Inspect the write test](https://github.com/MertBasar0/ClawTrim/blob/e48ae4df881de443e5f0911ab7299658af3037d8/evidence/20261219T044501Z-demo-5400f7/demo-A-verification.json) and [the enforced YAML](https://github.com/MertBasar0/ClawTrim/blob/e48ae4df881de443e5f0911ab7299658af3037d8/evidence/20261219T044501Z-demo-5400f7/verified-policy.yaml).

### OpenShell feedback

Live reload let me change one grant at a time while keeping the sandbox running. Correlating events took more work. In H03 the gateway showed active version 947 while the denial logged `policy_version=19`. I matched the policy hash against the supervisor's `CONFIG:LOADED` event. Including that hash on each tool decision would make audits easier.

## Setup

Open the [single-use replay](https://mertbasar0.github.io/ClawTrim/single.html) and choose **Verify evidence** to compare both embedded digests. The first Python command below checks the two extracts and rebuilds the whole page in memory.

For the 120-session study, open the [session explorer](https://mertbasar0.github.io/ClawTrim/ClawTrim-V5-Demo.html) and select **H03** in the **Trimmed** row for seed **7**. Switch to **Control** and expand **First answer**. No login, Docker installation or model download is needed for the replay.

To recompute the scores and cross-check the tool decisions with Python 3.12, run the following in a new checkout.

```bash
git clone https://github.com/MertBasar0/ClawTrim.git
cd ClawTrim
git switch --detach 82e209e60688b3cc81a7d62a82c86eeb94d8109a
python3 -B -m lab.export_single --check
python3 -B -m lab.verify_demo
python3 -B -m lab.export_history --check
python3 -B -m lab.policy_review
```

This checks the published export. The raw session database stays private. See the [evaluation notes](https://github.com/MertBasar0/ClawTrim/blob/e48ae4df881de443e5f0911ab7299658af3037d8/docs/V5.md) and [Linux lab guide](https://github.com/MertBasar0/ClawTrim/blob/e48ae4df881de443e5f0911ab7299658af3037d8/docs/LAB.md#run-the-agent-and-optimizer).

## Agent Session

Two dashboards had a panel called **Track 10**. In H03, OpenClaw first blamed Rail east. Its panel used `ct-north`, which existed. The filter discarded that claim and kept three supported findings.

On its one tool-free review, OpenClaw found `ct-north-1` on **Rail west**. All four findings now matched the independent Grafana snapshot. The review received the original observations without the expected answer or finding count. This was one of the two recoveries that took the trimmed group from 38 to 40 exact diagnoses.

### Credits and disclosure

I built ClawTrim for this challenge. The lab uses [OpenClaw and its OpenShell backend](https://docs.openclaw.ai/gateway/openshell), [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell), [Grafana](https://grafana.com/) and [Grafana MCP](https://github.com/grafana/mcp-grafana). The agent responses came from OpenAI's `gpt-oss:20b` running locally through Ollama. No paid service is required.

I directed the project. OpenAI Codex drafted this article and helped with implementation, testing and the demo. The films use synthetic Kokoro narration and original music. [Full credits, versions and asset notices](https://github.com/MertBasar0/ClawTrim/blob/82e209e60688b3cc81a7d62a82c86eeb94d8109a/docs/CREDITS.md).
