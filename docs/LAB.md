# ClawTrim lab guide

[Overview](../README.md) · [Recorded replay](../demo/replay.html) · [Video and chapters](../demo/Presentation.md)

Run commands from the repository root. The first section uses only Python and a browser. For the standalone English version, open `demo/replay.html` directly. It has no server connection or live launch control.

## Local dashboard

Choose **Temporary access** for the [operator approval workflow](HISTORY.md). For the original permission search, use **Console**. The public [dashboard replay](https://mertbasar0.github.io/ClawTrim/history.html) requires no installation.

```bash
python3 -B -m lab.dashboard
```

Open [ClawTrim on localhost](http://127.0.0.1:8765). The dashboard binds to the loopback interface. Run the server from WSL with the normal user account. It starts each lab job through `lab/isolated`. The dashboard and recorded playback only require Python 3.12 and a modern browser. Live execution also needs the lab dependencies below.

| Control | Behavior |
| --- | --- |
| **Canlı çalıştır / Run live** | Starts one full policy search, verifies the reduced policy on two fixtures, then runs a fresh agent demo on that policy. Allow several minutes. |
| **Durdur / Stop run** | Interrupts the job and lets the lab reset grants and shut down. During startup the interrupt takes effect when the Python runner starts. Closing a browser tab leaves the job running. |
| **Kaydı oynat / Replay** | Plays the latest audited search and corresponding agent demo in accelerated order. Pause, resume or end playback without running Docker or a model. |
| **Permission optimization** | Select a cell to inspect one of the 64 tested subsets and the first denied tool. The counter excludes extra removal and restoration trials. |
| **Erişimi karşılaştır / Compare access** | Open the four-stage table after the first access probe. Each column fills in as the probe and the agent finish. Older recordings without probes hide this button. |
| **Grafana task / Unauthorized action** | Inspect the latest verified findings and the source of the write attempt. A test client checks the guard during search. OpenClaw issues the final attempt itself. |
| **All events / Download policy** | Filter the activity log or download the verified YAML. The download stays unavailable during a run, on failure, or during replay. |

The diagram counts MCP decisions in the current or most recent agent turn. The event stream also includes deterministic replays. A supervisor decision is provisional until the agent transcript, active policy, Grafana snapshots and final report agree. The dashboard marks the run verified after both evidence bundles pass independent audits and the lab exits successfully. Unfinished runs never replace the last verified pair. On reload, the browser receives a snapshot through server-sent events. Recorded milestones without separate timestamps use the preceding supervisor timestamp.

Use the globe control to switch between Turkish and English, and the adjacent icon for fullscreen. Press Ctrl+C in the server terminal to stop the monitor. Use `--port` to change its port. For a terminal-only event stream, run `bash lab/isolated bash lab/experiment.sh --showcase`.

The optional browser tests require Node.js and Chromium. After the lab install, use the pinned Playwright Core CLI to download the matching browser for your normal user. The first test opens the standalone recording with the browser offline. The second starts its own temporary loopback server.

```bash
node "$HOME/.local/share/clawtrim-lab/node_modules/openclaw/node_modules/playwright-core/cli.js" install chromium --only-shell
node tests/replay.mjs
node tests/dashboard.mjs
```

The dashboard uses local assets. The OpenClaw icon comes from the installed OpenClaw package under its [MIT license](../ui/OpenClaw-LICENSE). The orange dashboard symbol is drawn for ClawTrim. The recorded video predates this icon change. See [credits](CREDITS.md). [Geist](../ui/fonts/geist-OFL.txt) and [JetBrains Mono](../ui/fonts/jetbrains-mono-OFL.txt) use the SIL Open Font License.

## Run the agent and optimizer

Use a disposable x86-64 Linux environment with Bash, Python 3.12, curl, npm, Node.js, OpenSSL, `flock` and `unsquashfs`. The recorded setup used WSL2 with Docker Engine in Linux. The user must be able to run Docker and reach private bridge IPs from the host. Docker configurations that only expose published ports will not work. Reserve the lab names and ports listed under [Isolation](#isolation).

1. Use the normal Linux user account. Check that `docker info` succeeds. The SDK check does not need a model.
2. For a full agent run, have `ollama` on the isolated PATH and the `gpt-oss:20b` weights available. On a dedicated machine with the standard Linux Ollama service, `ollama pull gpt-oss:20b` downloads them. The launcher links installed weights from `/usr/share/ollama/.ollama/models` or uses a prepopulated `~/.local/share/clawtrim-lab/models` tree. The lab does not download model weights or contact a hosted model. See the [tested model digest](../evidence/20261219T043735Z-agent-105f51/manifest.json).
3. Install the lab runtime. The script downloads and verifies a pinned OpenShell Snap, extracts it into lab storage, installs the two npm lockfiles and builds a Docker image. It refreshes the lab's own Node dependencies. Do this while the lab is stopped. Initial installation and image pulls need internet access.

```bash
bash lab/isolated bash lab/install.sh
bash lab/isolated bash lab/check.sh
```

4. Start the dashboard and choose **Run live**. The terminal equivalent is `bash lab/isolated bash lab/experiment.sh --showcase`. This runs a new search, compares actual access and finishes with an agent write test using the new policy. The terminal emits JSON events prefixed with `CTEVENT`.

To run the search and demo separately, start with the following commands.

```bash
python3 -B -m unittest discover -s tests -v
bash lab/isolated bash lab/experiment.sh
```

Use the newly printed evidence directory for both commands below. The example path points to the recorded search. The live demo will reject it if your private MCP address or policy hash differs.

```bash
bundle=evidence/20261219T043735Z-agent-105f51
python3 -B -m lab.audit "$bundle"
bash lab/isolated bash lab/experiment.sh --demo "$bundle"
```

The [recorded demo](../evidence/20261219T044501Z-demo-5400f7/demo-A-verification.json) includes four allowed MCP calls and a denied `create_folder` in the same OpenClaw session. Inspect its [agent commands](../evidence/20261219T044501Z-demo-5400f7/demo-A-agent.json) and [search proof](../evidence/20261219T043735Z-agent-105f51/summary.json). Recheck the demo offline with `python3 -B -m lab.audit evidence/20261219T044501Z-demo-5400f7`.

The audit runs offline. The live demo first audits the search, then reuses the exact winning policy on fresh Grafana data. A real agent executes three commands in one session. It retrieves panel references, lists available datasources, and attempts to create an empty test folder. The agent must return the exact diagnosis and report the write decision. The host requires HTTP 403 with an OpenShell L7 policy denial, a matching supervisor log, and unchanged observed Grafana state. A changed endpoint or effective policy hash requires a new search.

## How the search works

1. A host control creates an empty folder through MCP and verifies it in Grafana. A new fixture contains two in-scope dashboards with five panels, a decoy dashboard and two provisioned Grafana test datasources.
2. A fresh `openclaw agent --local` session runs with six permitted reads. The only agent tool is sandboxed `exec`. The model receives two explicit commands and compares their raw results. A small Python client inside OpenShell speaks MCP over Streamable HTTP. OpenShell makes the native tool decisions. OpenClaw handles command execution and the model turn.
3. The host checks the command transcript, raw observations and exact, duplicate-free report against the Grafana REST API. The agent has no access to the expected answer. Each check compares snapshots of the three controlled dashboards, visible folders and datasource metadata.
4. The host applies all 64 subsets of the six allowed tool names, including the empty set. It replays the same workload against the live server without sampling the model for each candidate. Each denial must agree with the client and fresh supervisor decisions. A timeout, partial response, changed state, missing decision, unexpected output or restarted sandbox invalidates the run.
5. The optimizer selects the smallest passing subset, removes each retained permission separately, and restores it after a confirmed failure. For a three-tool winner this takes 71 live replays.
6. After the baseline, fresh OpenClaw sessions diagnose the same dashboards under the minimum, restored and reduced policies. A fifth session uses new dashboards under the reduced policy. Each session has a separate write check. Only a complete success exports `verified-policy.yaml`. The runner resets the lab to zero tool-call grants and stops its services.

The recorded run passed with 3 of 6 tool permissions. All 22 smaller subsets failed. Eight subsets passed and 56 produced confirmed denials.

| Retained | Removed |
| --- | --- |
| `search_dashboards` | `search_folders` |
| `get_dashboard_panel_queries` | `get_dashboard_summary` |
| `list_datasources` | `list_dashboard_versions` |

### Compare actual access

The [access checks](../lab/access.py) run before each of four agent sessions on fixture A. A host-driven client in the same sandbox tries all three reads, even after a denial. The optimizer must remove exactly these three tools. Both six-grant phases must have the same effective policy hash, as must both three-grant phases. Every phase uses the original dashboard UID and control folder. Each successful response must match the host's Grafana snapshot.

| Read | Grafana counter sampled during the three probes |
| --- | --- |
| `get_dashboard_summary` | API server GET on a v2 dashboard resource |
| `list_dashboard_versions` | GET on `/api/dashboards/uid/:uid/versions` |
| `search_folders` | GET on `/api/search/` |

Each monitored counter must increase by one under six grants and stay unchanged under three. These are endpoint counters over a short, isolated interval. Other calls such as discovery are outside this measurement. The agent and host REST verifier run outside the interval. Concurrent activity on those endpoints can invalidate the comparison. Use the pinned Grafana and MCP versions and leave the test instance idle.

Each `*-access.json` contains the client results, selected counters, sandbox identity and OpenShell supervisor lines. A removal requires HTTP 403 from the Grafana L7 policy for lack of an allow rule. The separate `create_folder` check must hit the explicit deny rule even with all reads enabled. The comparison client uses a fresh MCP session per phase. Its traffic is counted separately from the 71 policy trials and the agent's own calls.

The minimum applies to this workflow, these candidate names and this MCP server. Handshake methods, tool discovery, binary, endpoint and the explicit `create_folder` deny stay fixed. The experiment does not measure arbitrary agent plans, argument restrictions, long-lived connections, or least privilege for other Grafana tasks. The exported policy embeds the lab network address and Python binary. Keep it scoped to this disposable environment.

## Evidence and reuse

- `summary.json` records the result and minimum. `search.json` contains the individual replay decisions, matching supervisor events and necessity checks. The numbered policy files contain gateway readbacks.
- Each session has an agent result, a verification file with observations and a post-run snapshot. The latest format includes matched command IDs, a model digest and the tested YAML digest. The demo produces a separate directory with its own summary, decision and supervisor trace.
- `python3 -B -m lab.audit <directory>` checks the manifest and recomputes the diagnosis. For a search it also rechecks all trials and reruns selection offline. Checksums detect changes against the manifest. They provide no author authentication.
- `lab.optimizer.optimize(candidates, evaluate, exhaustive=True)` is independent of Grafana. The callback returns PASS, FAIL or INCONCLUSIVE. The optional `previous` set flags additions as REGRESSION and withholds the minimum for review. The default search tests subsets in increasing size until the first success. Exhaustive search has exponential cost.

## Isolation

Always use `lab/isolated` to launch live commands. It resets the environment and keeps HOME, XDG directories, OpenClaw state, agent database, mTLS keys and workspace in `~/.local/share/clawtrim-lab`. The private OpenShell gateway uses loopback port 27670. A dedicated Ollama process uses loopback port 21434 with cloud features disabled. The personal OpenClaw gateway and system Ollama daemon are left alone.

The lab uses the `clawtrim-test` Docker network, containers `clawtrim-grafana` and `clawtrim-mcp`, and the `clawtrim-probe:v1` image. Use these names only for this lab. The lab shares the local Docker Engine, RAM and GPU. Ollama reported about 13.6 GiB across CPU and GPU for this model. On a busy WSL machine, check `free -h` before a live run. Concurrent builds can exhaust swap and stall inference. A stopped model or incomplete turn invalidates the run. A directory with `INCONCLUSIVE` in its summary cannot be used as a verified policy.

Grafana and MCP run on the internal `clawtrim-test` network with no published ports. Anonymous Editor access is enabled for the synthetic fixtures. Keep production data and credentials out of this network. Each run preserves its synthetic dashboards and positive-control folder. If the Docker engine requires an explicit subnet for a static container IP, create the dedicated internal `clawtrim-test` network with a free private IPv4 subnet before the first run. The local sandbox and installation persist between runs.

Pinned components include OpenShell 0.1.9 (Snap revision 2609), OpenClaw and @openclaw/openshell-sandbox 2026.12.14, Node 26.12.1, Grafana 13.4.0, MCP Grafana 2.7.0 and Python 3.12.

On this stack `openshell sandbox stop` reported success while Docker recorded exit code 1 for both stopped sandbox containers. The agent sandbox logged SIGTERM before supervisor confirmation. The recorded checks completed before shutdown. Both sandbox containers stopped without an OOM kill and the private service ports closed.

## SDK smoke check without a model

```bash
bash lab/isolated bash lab/check.sh
```

For an interactive SDK test use `bash lab/isolated bash lab/run.sh` and then `bash lab/isolated bash lab/stop.sh`. This uses a separate SDK sandbox scope.

### What the SDK check measures

Every run creates one uniquely named control folder via a host-side MCP call. This verifies the server accepts the write. The host then records the folder inventory and dashboard JSON. Each phase uses a new MCP session in the same running sandbox, with the same Python binary, IP, port, method and path. Only the policy changes.

| MCP tool | Read policy | Trimmed | Restored |
| --- | ---: | ---: | ---: |
| search_dashboards | 200 | 200 | 200 |
| create_folder | 403 | 403 | 403 |
| get_dashboard_panel_queries | 200 | 403 | 200 |

The test requires the actual checkout dashboard and the seeded panel's datasource UID. It verifies L7 denial bodies, corresponding OpenShell supervisor decisions, unchanged Grafana snapshots, unchanged sandbox and main process identities, and equal initial and restored effective policy hashes. Each phase waits for policy activation. Failure to meet an assertion stops the run. Only a fully passing run produces a GO summary.

The host supplies policy changes. The sandbox has no control-plane credentials. The initial policy uses a placeholder host and the harness renders the test container's private IP before the first MCP request. The OpenClaw plugin is registered through its SDK in a minimal lifecycle harness. This test exercises native enforcement and live policy reload. It does not test model reasoning, a long-lived MCP connection, tool argument filtering, arbitrary MCP servers or automatic least-privilege discovery.

### Audit a recorded SDK run

```bash
cd evidence/20261218T030602Z
sha256sum -c SHA256SUMS
cat summary.json
diff -u read.yaml trimmed.yaml
grep 'rule_methods=tools/call' trimmed-openshell.log
```

Each evidence directory contains host control results, Grafana snapshots, client results, effective policies, filtered OpenShell logs and checksums. Checksums detect changes relative to the manifest. They do not authenticate its author. On 0.1.9 the embedded policy_version in some JSONRPC log lines differs from the gateway version. Correlate each isolated phase using CONFIG:LOADED hashes and the effective policy, alongside the client and server state checks.
