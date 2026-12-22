# ClawTrim

**The replay showed 52.7 seconds left. The second read of the approved dashboard still got a 403.** An operator approved one history read on one Grafana dashboard. NVIDIA OpenShell enforced the tool and network policy. ClawTrim checked the dashboard ID and consumed the grant before forwarding the request.

[**Watch the 101-second demo**](https://mertbasar0.github.io/ClawTrim/#single) · [**Try the interactive replay**](https://mertbasar0.github.io/ClawTrim/single.html) · [Run the live console](docs/SINGLE-USE.md#run-locally) · [Inspect the recorded checks](docs/single-use-checks.csv)

[![One dashboard. One read. ClawTrim with NVIDIA OpenShell. Watch the operator decision and five separate failure tests.](demo/ClawTrim-OpenShell-Single-Use-EN-Cover.png)](https://mertbasar0.github.io/ClawTrim/#single)

[MP4](demo/ClawTrim-OpenShell-Single-Use-EN.mp4) · [English captions](demo/ClawTrim-OpenShell-Single-Use-EN.srt) · [Chapters and transcript](docs/Single-Use-Film.md) · [Allow once at 00:16](https://mertbasar0.github.io/ClawTrim/#allow-once) · [Retry at 00:40](https://mertbasar0.github.io/ClawTrim/#retry) · [Five failure tests at 01:00](https://mertbasar0.github.io/ClawTrim/#failures)

## One dashboard, one read

ClawTrim finds the smallest set of Grafana tools that lets OpenClaw diagnose broken panels. For a second task, the agent needed the two most recent revisions of a rollout dashboard. In run `622ad2b8`, one operator approved a single use of `list_dashboard_versions` for up to 90 seconds.

| OpenClaw attempt | NVIDIA OpenShell | ClawTrim | HTTP | Grafana history GETs |
| --- | --- | --- | ---: | ---: |
| Before approval | Tool denied | — | 403 | 0 |
| Different dashboard | Tool allowed | Wrong ID, one read left | 403 | 0 |
| Approved dashboard | Tool allowed | Use consumed | 200 | 1 |
| Repeat with time left | Tool allowed | Already used | 403 | 0 |
| After rollback | Tool denied | — | 403 | 0 |

OpenShell also blocked a direct connection to the upstream MCP server. Both revisions matched Grafana. All five separate write probes were denied. Rollback began 37.73 seconds into the budget and the original policy hash was back **1.17 seconds later**.

[Replay the operator run](https://mertbasar0.github.io/ClawTrim/single.html#operator) and choose **Other ID**, **Read** and **Retry** to follow the remaining use. Then try [a refusal](https://mertbasar0.github.io/ClawTrim/single.html#declined), [late approval](https://mertbasar0.github.io/ClawTrim/single.html#timeout), [task failure](https://mertbasar0.github.io/ClawTrim/single.html#task-error), [expiry](https://mertbasar0.github.io/ClawTrim/single.html#expired) or [loss of the owner process](https://mertbasar0.github.io/ClawTrim/single.html#owner-lost). Those five tests used a scripted MCP client and a separate timed tool grant. Every final probe returned 403 with zero history GETs.

Open [the standalone file](demo/single.html) offline or run `python3 -B -m lab.export_single --check` from this checkout to verify both extracts and the complete HTML. [What the checks establish](docs/SINGLE-USE.md#replay-the-operator-run-and-five-failure-tests-offline)

## Timed access across dashboards

[**Watch the 73-second demo**](https://mertbasar0.github.io/ClawTrim/#access) · [**Replay the dashboard**](https://mertbasar0.github.io/ClawTrim/history.html) · [Run the live console](docs/HISTORY.md) · [Watch the 120-session film](https://mertbasar0.github.io/ClawTrim/#v5)

[![Human approval and automatic revocation. NVIDIA OpenShell denies the first read, allows the approved read and blocks it again.](demo/ClawTrim-OpenShell-Temporary-Access-EN-Cover.png)](https://mertbasar0.github.io/ClawTrim/#access)

[MP4](demo/ClawTrim-OpenShell-Temporary-Access-EN.mp4) · [English captions](demo/ClawTrim-OpenShell-Temporary-Access-EN.srt) · [Chapters and transcript](docs/Temporary-Access.md) · [Approval at 00:20](https://mertbasar0.github.io/ClawTrim/#approval) · [Rollback at 00:46](https://mertbasar0.github.io/ClawTrim/#revocation)

An agent can diagnose broken panels with three reads. To explain a rollout, it needs the last two revisions of a Grafana dashboard. The same OpenClaw session tried `list_dashboard_versions` three times on `POST /mcp` in verified run `5b2db206`.

| Phase | OpenShell policy | History call | History GETs reaching Grafana | Separate `create_folder` probe |
| --- | --- | --- | ---: | --- |
| Before approval | v22 · 3 reads | Denied · 403 | 0 | 403 |
| Operator approved | v23 · 4 reads | Allowed · 200 | 1 | 403 |
| After automatic rollback | v24 · 3 reads | Denied · 403 | 0 | 403 |

The operator approved a **90-second window**. ClawTrim verified both revisions against Grafana and started rollback **16.71 seconds** into that budget. The original policy hash was back **1.16 seconds** later. The final denial came from a fresh call. The original diagnosis still found all three issues.

[Step through the request](https://mertbasar0.github.io/ClawTrim/history.html#request), [inspect the rollback](https://mertbasar0.github.io/ClawTrim/history.html#revoke) or [compare the full policy hashes](docs/temporary-access.csv). The public replay is read-only. For real decisions, [install the isolated lab](docs/LAB.md#run-the-agent-and-optimizer), run `python3 -B -m lab.dashboard` and open [Temporary access](http://127.0.0.1:8765/history). Choose **Run live** and approve or decline in the browser.

The temporary read covers **all dashboards visible to that sandbox**. The local console trusts the host operator. The watchdog starts rollback when the task ends or the budget expires. Policy propagation takes additional time. [Scope, failure paths and verification](docs/HISTORY.md)

## Try a policy change

Open [**Swap a read** in the policy lab](https://mertbasar0.github.io/ClawTrim/policy-review.html#29) or save [the offline HTML](demo/policy-review.html). Both policies have three grants. Trial 29 cannot list data sources. **Optimize permissions** restores that read, drops dashboard versions and shows the four allowed calls in trial 31. **One extra** passes the task but requires review. The editor uses the earlier 64 recorded probes and shows matching V5 sessions separately.

Check [the proposed YAML](policies/grafana.yaml) locally with `python3 -B -m lab.policy_review`. The [GitHub Actions workflow](.github/workflows/policy-review.yml) compares the proposal with the base revision. It reports added, removed and missing tools without deploying a policy. [Follow the real pull request](https://github.com/MertBasar0/ClawTrim/pull/1) · [CLI, decision rules and workflow setup](docs/Policy-Review.md)

## The 120-session film

[**Watch the 100-second evaluation**](https://mertbasar0.github.io/ClawTrim/#v5) · [**Explore 120 sessions**](https://mertbasar0.github.io/ClawTrim/ClawTrim-V5-Demo.html) · [OpenShell decisions](docs/openshell-decisions.csv) · [Verified policy](evidence/20261219T044501Z-demo-5400f7/verified-policy.yaml)

The earlier frozen V5 study measures which permissions the diagnosis needs. The two operator approvals and five scripted controls are separate experiments.

[![ClawTrim V5. Half the permissions. 40 out of 40 final diagnoses verified with three read tools.](demo/ClawTrim-V5-OpenShell-Cover.png)](https://mertbasar0.github.io/ClawTrim/#v5)

[MP4](demo/ClawTrim-V5-OpenShell-EN.mp4) · [English captions](demo/ClawTrim-V5-Captions-EN.srt) · [Offline HTML](https://github.com/MertBasar0/ClawTrim/raw/refs/heads/main/demo/ClawTrim-V5-Demo.html) · [Chapters and transcript](docs/V5.md) · [Run the lab](docs/LAB.md)

## Watch OpenShell make the decision

Jump to [00:54](https://mertbasar0.github.io/ClawTrim/#openshell) or open [the interactive demo](https://mertbasar0.github.io/ClawTrim/ClawTrim-V5-Demo.html). Select **H03** in the **Trimmed** row for seed **7**, then switch to **Control**. Both sessions use the same test dashboards. Each request below uses `POST /mcp` and `tools/call`.

| UTC on 20 Dec 2026 | Session | MCP tool | OpenShell |
| --- | --- | --- | --- |
| 07:26:14.640 | Trimmed | `get_dashboard_panel_queries` | Allowed |
| 07:27:34.012 | Control | `search_dashboards` | Allowed |
| 07:27:34.024 | Control | `get_dashboard_panel_queries` | Denied · HTTP 403 |
| 07:27:34.033 | Control | `list_datasources` | Allowed |

The supervisor matched the tool name at layer 7. Nine milliseconds after the denial, the agent could still list data sources. Without the panel queries it could no longer complete the diagnosis. OpenClaw returned `{"error":"incomplete"}`. [Inspect the full trace](docs/openshell-decisions.csv).

## What happened in the last 120 sessions?

The frozen V5 evaluation ran 20 synthetic Grafana scenarios with two model seeds (7 and 2026) and three permission groups. Each row below counts the same 40 sessions through three grading stages.

| Read tools | Exact first answers | After deterministic filtering | Exact final diagnoses |
| --- | ---: | ---: | ---: |
| 6 · Full | 24/40 | 37/40 | 37/40 |
| 3 · Trimmed | 26/40 | 38/40 | **40/40** |

**40 more sessions tested the boundary.** Each two-tool control removed one required permission. OpenShell denied all 40 targeted calls and allowed 84 others. All 40 agents reported incomplete data. These are expected task failures, counted separately from diagnoses.

**The three exceptions remain visible.** With six tools, H07 missed a finding and G10 returned invalid JSON (both seed 2026). G08, seed 7, had no recorded review response and remains inconclusive. The comparison describes this workflow and two seeds. It cannot establish that reducing access improves a model's accuracy.

[![Session map showing all diagnostic results and negative controls](demo/ClawTrim-V5-Demo-Preview.png)](https://mertbasar0.github.io/ClawTrim/ClawTrim-V5-Demo.html)

### Why Track 10 matters

Two dashboards had a panel called *Track 10*. The first H03 response blamed Rail east, where the data source existed. The [filter](lab/study4_verify.py) removed the unsupported claim. OpenClaw [reviewed the same evidence](lab/v5_review.py) with [tools disabled](lab/v5_delivery.py) and found the missing source on Rail west. V5 released only supported findings. The host scored all four against the independent snapshot. H07, seed 2026 was the other trimmed recovery.

Each session in the demo exposes the recorded decisions, observations, answers and evidence hashes. Switch between **First answer**, **Filtered** and **Final V5**, or export the rows as CSV. [Read the evaluation notes](docs/V5.md) for the protocol, warnings and limits.

## Recompute the public results

The evidence checks use Python 3.12 and its standard library on Windows and Linux. They read local files without starting an agent, a server or a model. On Windows, use `python` in place of `python3`.

```bash
git clone https://github.com/MertBasar0/ClawTrim.git
cd ClawTrim
python3 -B -m lab.verify_demo
python3 -B -m lab.export_replay --check
python3 -B -m lab.export_history --check
python3 -B -m lab.export_single --check
python3 -B -m lab.export_policy_review --check
python3 -B -m lab.policy_review
python3 -B -m unittest discover -s tests -p test_portability.py
```

The [verifier](lab/verify_demo.py) replays grading from the exported answers, checks the 444 tool decisions and compares the [frozen source inventory](demo/v5-freeze.json) with the checked-out files. The public data lets you check consistency. Raw V5 transcripts and the lab database stay private.

The [verification workflow](.github/workflows/verify.yml) checks four recorded runs, four standalone HTML files and the V5 export on both platforms. The portability tests check case-sensitive manifest order and the UTF-8 output of all four policy decisions with a Turkish Windows code page. On Linux or WSL, run `python3 -B -m unittest discover -s tests` for the full suite, including Unix sockets and the revocation watchdog.

## How we selected the three permissions

A separate, earlier experiment tried every subset of six candidate reads. It also tested an explicit write denial in a successful diagnostic session. The 64 trials and the folder write are outside the 120-session evaluation.

Open [the access replay](https://mertbasar0.github.io/ClawTrim/replay.html) or save [demo/replay.html](demo/replay.html) locally. The [original 96-second video](demo/ClawTrim-Demo-EN.mp4) shows the first experiment. The replay includes the repeated access checks on fresh fixtures. [Original chapters](demo/Presentation.md) · [Original captions](demo/ClawTrim.en.srt) · [Türkçe ekran görüntüsü](docs/clawtrim-tr.png)

1. Open **Compare access** to see which requests reached Grafana. Select **Replay** to watch the recorded decisions. Use **End replay** to return to the verified result at any point.
2. Open **Permission optimization**. Compare trials **12** and **31**. Both can find dashboards and read panel queries. Adding only `list_datasources` makes the difference.
3. Open **Unauthorized action**. The same session shows four allowed reads and a rejected `create_folder`. In the video this starts at **0:55**.
4. Open **Grafana task** for the missing IDs, then **Download policy** for the exact YAML tested in the lab.

### What the access experiment established

| Check | Observed result | Evidence |
| --- | --- | --- |
| Search over six candidate reads | 64 subsets, 8 passed and 56 denied | [Trial records](evidence/20261219T043735Z-agent-105f51/search.json) |
| Minimum for this workflow | All 22 smaller subsets failed. Removing any retained read broke the task. Restoring it fixed the task. | [Search summary](evidence/20261219T043735Z-agent-105f51/summary.json) |
| Removed reads | Each tool returned 200 → 403 → 200 → 403. Each matching Grafana GET counter increased by 1 → 0 → 1 → 0. | [Before](evidence/20261219T043735Z-agent-105f51/baseline-access.json) · [After](evidence/20261219T043735Z-agent-105f51/minimum-access.json) · [Restored](evidence/20261219T043735Z-agent-105f51/restored-access.json) · [Trimmed again](evidence/20261219T043735Z-agent-105f51/retrimmed-access.json) |
| Fresh OpenClaw sessions | 3/3 findings in each of four sessions on the original dashboards, 2/2 on new dashboards | [Original](evidence/20261219T043735Z-agent-105f51/minimum-A-verification.json) · [Holdout](evidence/20261219T043735Z-agent-105f51/minimum-B-verification.json) |
| Final agent session | 3/3 findings, four reads allowed, one write denied. Observed Grafana state unchanged. | [Agent commands](evidence/20261219T044501Z-demo-5400f7/demo-A-agent.json) · [Supervisor decisions](evidence/20261219T044501Z-demo-5400f7/demo-A-verification.json) |

### Where enforcement happens

OpenClaw runs the agent loop with the local `gpt-oss:20b` model. The agent invokes three prescribed sandbox commands through `exec`. A Python client makes the MCP calls, including one query lookup per dashboard. The agent compares panel references with the returned inventory and reports missing IDs. A separate host verifier computes the expected answer from the Grafana REST API, including an out-of-scope dashboard to catch incorrect matches.

Both the inventory read and folder write use `POST /mcp`. The NVIDIA OpenShell supervisor distinguishes them by MCP tool name. The host checked that the server accepts a control write before taking the baseline snapshot. The write denial stayed fixed during optimization.

```yaml
# Excerpt from the verified endpoint policy
rules:
  - allow: {method: tools/call, tool: get_dashboard_panel_queries}
  - allow: {method: tools/call, tool: list_datasources}
  - allow: {method: tools/call, tool: search_dashboards}
deny_rules:
  - {method: tools/call, tool: create_folder}
```

The [optimizer](lab/optimizer.py) replays a fixed workload against the live MCP server for each subset. It runs 71 trials including restoration and removal checks. Six model sessions cover the four stages on the original dashboards, fresh dashboards and the final demo. The [host](lab/enforcement.py) waits for policy activation and checks the effective rules, loaded hash, new supervisor decisions and stable sandbox identity. Missing evidence stops the search.

A separate [test client](docs/LAB.md#compare-actual-access) in the same sandbox tries the three removed reads before each diagnosis on the original dashboards. It checks actual response data, OpenShell decisions and the change in each monitored Grafana GET counter. The table in **Compare access** shows these measurements alongside the agent's findings.

The result applies to the six read names, this client and this workflow. Another plan could use different tools. The search does not minimize individual arguments, file permissions or handshake methods. The exported YAML includes the lab's private address and Python path. Keep it in the disposable lab.

### Verify the earlier search and write test

The following commands use the standard library and the committed evidence. They do not start any services or call a model.

```bash
python3 -B -m lab.audit evidence/20261219T043735Z-agent-105f51
python3 -B -m lab.audit evidence/20261219T044501Z-demo-5400f7
python3 -B -m lab.export_replay --check
```

Both audits should print `VERIFIED`. The first recomputes the search, the second checks the final agent session. The export check reconstructs the HTML from the audited pair and compares every byte. Checksums detect inconsistency with the manifests. They do not authenticate the author.

## Run a fresh experiment

For the [operator approval workflow](docs/HISTORY.md), select **Temporary access**. For a local server with playback, run `python3 -B -m lab.dashboard` and open [127.0.0.1:8765](http://127.0.0.1:8765). The globe switches between Turkish and English. Running a fresh agent requires the [Linux lab setup](docs/LAB.md#run-the-agent-and-optimizer), including Docker Engine, Ollama and local model weights. **Run live** creates test dashboards and control folders in the disposable environment.

- [Setup, runtime versions, isolation and known limits](docs/LAB.md)
- [OpenClaw agent configuration and command checks](lab/agent.py)
- [Independent Grafana verifier](lab/fixture.py)
- [SDK smoke test without a model](docs/LAB.md#sdk-smoke-check-without-a-model)
- [Credits and third-party notices](docs/CREDITS.md)

Built for the [OpenClaw Challenge, Round 2](https://dev.to/challenges/openclaw-2026-12-16) in **Workshop Wonders**, with NVIDIA OpenShell for **North Pole Security**.
