# One history read on one dashboard

[Watch the film](https://mertbasar0.github.io/ClawTrim/#single) · [Open the interactive replay](https://mertbasar0.github.io/ClawTrim/single.html) · [Read the transcript](Single-Use-Film.md) · [Inspect the recorded calls](single-use-checks.csv)

The [local console](http://127.0.0.1:8765/single) asks an operator to allow one `list_dashboard_versions` call for the displayed synthetic Grafana dashboard. It shows the target UID, the operator's decision, the remaining time and uses, the two verified revisions and the result of each access check. **Replay** uses the latest verified local approval. It cannot start the model or grant access.

## Replay the operator run and five failure tests offline

Open [demo/single.html](../demo/single.html) in a browser. You can copy this file to another computer and disconnect from the network. It includes both recordings, the player, fonts and artwork. It cannot start a model, issue a grant or contact the lab.

Start with [Operator approval](../demo/single.html#operator) and choose **Replay** or select an individual step. Run `622ad2b8` records a human decision in the local console and real OpenClaw calls. Watch **Reads left** stay at one after the wrong dashboard, then drop to zero on the approved read. **Inspect trace** shows UTC timestamps, policy hashes and the recorded probes. Playback compresses time between observations.

The five controls came from a separate run (`8b17a9e4`) with a scripted responder and a sandboxed MCP client. They exercise the [timed tool grant](HISTORY.md). Only the operator run tests the single-use dashboard restriction.

| Select a failure test | What to check |
| --- | --- |
| [Request declined](../demo/single.html#declined) | No tool added. The final call returned 403. |
| [Late approval](../demo/single.html#timeout) | A reply after the deadline left the policy unchanged. |
| [Task error](../demo/single.html#task-error) | Rollback began before expiry when the report failed. |
| [Grant expired](../demo/single.html#expired) | The watchdog started rollback at the time limit. |
| [Owner process lost](../demo/single.html#owner-lost) | The watchdog restored the policy when the owner disconnected. |

**Verify evidence** compares both embedded JSON recordings with their expected SHA-256 digests in the browser. For a full offline check, run one command at the repository root (use `python` on Windows).

```bash
python3 -B -m lab.export_single --check
```

This checks the reviewed [operator](single-use.json) and [failure](history-failures.json) extracts, reconciles the decisions, request counts, deadlines and policy changes, then rebuilds the entire HTML in memory for a byte comparison. It requires no private files. A mismatch stops the check without overwriting anything. It checks consistency against this checkout. It cannot authenticate the person who clicked the button.

On the original lab host, append `--audit-local` to recheck both private runs and the nine archived OpenClaw commands against the extracts. After editing the player, rebuild with `python3 -B -m lab.export_single`. With the [browser dependencies](LAB.md#local-dashboard) installed, `node tests/single-export.mjs` exercises a detached file in offline Chromium.

## Run locally

Use the [installed Linux lab](LAB.md#run-the-agent-and-optimizer), its pinned Docker images and the local `gpt-oss:20b` weights in `/usr/share/ollama/.ollama/models`. Start the console from the repository root.

```bash
python3 -B -m lab.dashboard
```

Choose **Single use** or **Tek kullanım**, then **Run live**. After the first diagnosis and native denial, check the target and choose **Allow once** or **Decline**. A decision expires after 180 seconds. Reloading the page reconnects to the same job. The console is loopback-only and trusts the local operator. Each decision token is bound to its own flow. The separate [timed access](HISTORY.md) page still demonstrates the broader, tool-level grant.

The same workflow also accepts an interactive terminal decision.

```bash
bash lab/isolated bash lab/scope.sh --terminal
```

## What the checks measure

The two dashboards have different UIDs and revision histories. The host takes independent Grafana snapshots. A single OpenClaw session issues a fresh sandbox command on every history turn. Two additional sessions diagnose the original missing data sources before and after the exercise.

| History turn | Target | Enforcement or result | Expected HTTP | Grafana history GETs | Uses left |
| --- | --- | --- | ---: | ---: | ---: |
| Before approval | A | OpenShell denies the tool | 403 | 0 | 0 |
| Other dashboard | B | ClawTrim rejects the UID | 403 | 0 | 1 |
| Approved read | A | Grafana returns revisions | 200 | 1 | 0 |
| Repeat | A | ClawTrim rejects a spent grant | 403 | 0 | 0 |
| After rollback | A | OpenShell denies the tool | 403 | 0 | 0 |

Each row also includes a separate host-driven `create_folder` check inside the sandbox. Every write must receive an OpenShell L7 denial. The GET column counts only the change during each agent measurement. The reference snapshots run outside those intervals. On decline or timeout the middle three turns are skipped, the policy stays unchanged and a fresh read must be denied.

NVIDIA OpenShell enforces the MCP tool list and network destination. The policy permits only the isolated ClawTrim relay as the MCP endpoint. During the grant, a separate direct-connect check must record an OpenShell network denial for the original MCP server. The relay accepts control messages only over the trusted host's private input pipe. It starts closed and checks the exact UID and the common monotonic deadline. A lock consumes the one use **before forwarding**. A failed upstream request cannot replenish it. The UI reports consumption separately from successful verification of the agent's answer.

An independent host watchdog starts the 90-second budget before changing the OpenShell policy. The relay closes at the end of the checks, and the watchdog restores the original three tools. It can also start rollback on expiry, task failure or loss of its owner. Policy restoration takes additional time. The host checks the restored policy hash, then tests the original task again. Cleanup applies a zero-tool policy before disposing of the sandbox.

The guarantee is at most one forwarded history call in one exclusive lab sandbox. The relay does not authenticate individual people or processes. A process sharing that sandbox could consume the use. The operator approves an opportunity to read, with no guarantee of successful delivery. Closing access cannot erase data already returned. The three existing diagnosis tools retain their prior scope.

## Verify the evidence

The launcher creates a private temporary OpenClaw home, a new internal Docker network, synthetic Grafana and MCP containers, a relay and an isolated gateway. It reserves ports 21434 and 27670 and shares the lab lock. Keep the original lab idle. The shell preserves a separate SQLite backup under `~/.local/share/clawtrim-lab/single/`. The evidence bundle under `evidence/` contains the backup ID and the measured receipts. Both remain local. These sessions are outside the frozen V5 study.

Replace the example path below with the run directory. The optional `--audit-local` checks the original SQLite messages against every command, response and model report. Without it the verifier checks the saved evidence alone. Both modes work offline.

```bash
python3 -B -m lab.single_verify evidence/20261222T082235Z-single-622ad2b8 --audit-local
```

### Automated tests

Run the live commands separately. The terminal test uses `scripted-test`. The browser tests drive the visible controls using Playwright and record `dashboard-test`. Neither represents a human decision. Browser screenshots stay under `submit-local/single-ui/`. See the [browser setup](LAB.md#local-dashboard).

```bash
python3 -B -m unittest discover -s tests
node tests/single-ui.mjs
bash lab/isolated bash lab/scope.sh --test
node tests/single-live.mjs --approve
node tests/single-live.mjs --decline
```

Running `bash lab/isolated bash lab/scope.sh` without arguments runs the separate feasibility probes, including concurrent reads and expiry, without starting a model.
