# ClawTrim

**How many MCP tools does OpenClaw need to find broken Grafana panels?** For the workflow in this lab, three out of six. NVIDIA OpenShell enforced all 64 combinations. The same agent that found every missing data source in the final session tried to create a folder. OpenShell returned HTTP 403.

[**Watch the 96-second demo**](https://raw.githubusercontent.com/MertBasar0/ClawTrim/main/demo/ClawTrim-Demo-EN.mp4) · [**Download the interactive replay**](https://raw.githubusercontent.com/MertBasar0/ClawTrim/main/demo/replay.html) · [Verified YAML](evidence/20261219T001858Z-demo-5aa9a1/verified-policy.yaml) · [Lab guide](docs/LAB.md)

![ClawTrim shows six read permissions reduced to three, all three broken panels found and a blocked create_folder request](docs/clawtrim-en.png)

[Video file](demo/ClawTrim-Demo-EN.mp4) · [English captions](demo/ClawTrim.en.srt) · [Chapters](demo/Presentation.md) · [Türkçe ekran görüntüsü](docs/clawtrim-tr.png)

## Inspect the run in a browser

Save [demo/replay.html](demo/replay.html) using **Download raw file**, then open it locally. The single file includes the dashboard, 107 recorded events and the policy. It starts in English and needs no account, network connection, Docker installation or model.

1. Select **Replay** to watch the recorded decisions. Use **End replay** to return to the verified result at any point.
2. Open **Permission optimization**. Compare trials **12** and **31**. Both can find dashboards and read panel queries. Adding only `list_datasources` makes the difference.
3. Open **Unauthorized action**. The same session shows four allowed reads and a rejected `create_folder`. In the video this starts at **0:55**.
4. Open **Grafana task** for the missing IDs, then **Download policy** for the exact YAML tested in the lab.

## What the run established

| Check | Observed result | Evidence |
| --- | --- | --- |
| Search over six candidate reads | 64 subsets, 8 passed and 56 denied | [Trial records](evidence/20261219T001501Z-agent-5ac01e/search.json) |
| Minimum for this workflow | All 22 smaller subsets failed. Removing any retained read broke the task. Restoring it fixed the task. | [Search summary](evidence/20261219T001501Z-agent-5ac01e/summary.json) |
| Fresh OpenClaw sessions | 3/3 findings on the original dashboards, 2/2 on new dashboards | [Original](evidence/20261219T001501Z-agent-5ac01e/minimum-A-verification.json) · [Holdout](evidence/20261219T001501Z-agent-5ac01e/minimum-B-verification.json) |
| Final agent session | 3/3 findings, four reads allowed, one write denied. Observed Grafana state unchanged. | [Agent commands](evidence/20261219T001858Z-demo-5aa9a1/demo-A-agent.json) · [Supervisor decisions](evidence/20261219T001858Z-demo-5aa9a1/demo-A-verification.json#L138-L145) |

## Where enforcement happens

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

The [optimizer](lab/optimizer.py) replays a fixed workload against the live MCP server for each subset. It runs 71 trials including restoration and removal checks. Only four sessions use the model across the search and final demo. The [host](lab/enforcement.py) waits for policy activation and checks the effective rules, loaded hash, new supervisor decisions and stable sandbox identity. Missing evidence stops the search.

The result applies to the six read names, this client and this workflow. Another plan could use different tools. The search does not minimize individual arguments, file permissions or handshake methods. The exported YAML includes the lab's private address and Python path. Keep it in the disposable lab.

## Verify with Python 3.12

The following commands use the standard library and the committed evidence. They do not start any services or call a model.

```bash
git clone https://github.com/MertBasar0/ClawTrim.git
cd ClawTrim
python3 -B -m lab.audit evidence/20261219T001501Z-agent-5ac01e
python3 -B -m lab.audit evidence/20261219T001858Z-demo-5aa9a1
python3 -B -m lab.export_replay --check
python3 -B -m unittest discover -s tests
```

Both audits should print `VERIFIED`. The first recomputes the search, the second checks the final agent session. The export check reconstructs the HTML from the audited pair and compares every byte. Checksums detect inconsistency with the manifests. They do not authenticate the author.

## Run a fresh experiment

For a local server with playback, run `python3 -B -m lab.dashboard` and open [127.0.0.1:8765](http://127.0.0.1:8765). The globe switches between Turkish and English. Running a fresh agent requires the [Linux lab setup](docs/LAB.md#run-the-agent-and-optimizer), including Docker Engine, Ollama and local model weights. **Run live** creates test dashboards and control folders in the disposable environment.

- [Setup, runtime versions, isolation and known limits](docs/LAB.md)
- [OpenClaw agent configuration and command checks](lab/agent.py)
- [Independent Grafana verifier](lab/fixture.py)
- [SDK smoke test without a model](docs/LAB.md#sdk-smoke-check-without-a-model)
- [Credits and third-party notices](docs/CREDITS.md)

Built for the [OpenClaw Challenge, Round 2](https://dev.to/challenges/openclaw-2026-12-16) in **Workshop Wonders**, with NVIDIA OpenShell for **North Pole Security**.
