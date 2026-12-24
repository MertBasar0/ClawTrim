# Credits and scope

ClawTrim was built for the December 2026 OpenClaw Challenge. Its contributions include the permission search, controlled Grafana fixtures, verification code, replay dashboard and the experiment that connects them.

| Component | Role in the recorded run |
| --- | --- |
| [OpenClaw](https://github.com/openclaw/openclaw) and [OpenShell sandbox plugin](https://docs.openclaw.ai/gateway/openshell) 2026.12.14 | Agent sessions, tool execution and remote sandbox backend |
| [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) 0.1.9 | Enforced the MCP policy and recorded tool decisions |
| [Grafana](https://grafana.com/) 13.4.0 and [Grafana MCP server](https://github.com/grafana/mcp-grafana) 2.7.0 | Dashboards, datasource inventory, MCP endpoint and REST verification |
| [Ollama](https://github.com/ollama/ollama) 0.20.6 and [OpenAI gpt-oss-20b](https://huggingface.co/openai/gpt-oss-20b) | Local inference and agent-generated reports |
| [Python](https://www.python.org/), [Node.js](https://nodejs.org/), [Docker](https://www.docker.com/) and Bash | Lab runtime, audit and orchestration |

The [run manifest](../evidence/20261219T001858Z-demo-5aa9a1/manifest.json) identifies the tested software and model digest. Dependencies are installed separately. The [runtime lockfile](../lab/runtime/package-lock.json) and [Node lockfile](../lab/runtime/node/package-lock.json) record npm package versions and integrity values. No paid API or account is needed to inspect the files.

## Network challenge

The [19.5-second silent film](https://mertbasar0.github.io/ClawTrim/#short) shows the [permission challenge](https://mertbasar0.github.io/ClawTrim/single.html#challenge) and [two recorded network audits](network-audit.json). Both runs used scripted approvals, separate from V5. The pointer and timing are edited. The animated preview shows the same sequence at 10 frames per second.

| Time | On screen |
| --- | --- |
| 00:00 | OpenClaw uses ClawTrim for one approved history read. Grafana returns HTTP 200. |
| 00:03 | A separate test client in the same sandbox tries to reach the MCP server directly. Will it get HTTP 200, HTTP 403 or no HTTP response? |
| 00:06 | No HTTP response. NVIDIA OpenShell blocked the TCP connection. |
| 00:09 | [Run 1](https://mertbasar0.github.io/ClawTrim/single.html#network/spent/1) shows a denial after use, 11.74 seconds before rollback began. |
| 00:12 | [Run 2](https://mertbasar0.github.io/ClawTrim/single.html#network/spent/2) shows a denial 12.70 seconds before rollback began. |
| 00:15 | Across four stages in each run, OpenShell blocked all eight direct connections. All 16 host checks passed. One approved history read reached Grafana per run. |

## One dashboard, one read

The [101-second film](https://mertbasar0.github.io/ClawTrim/#single) uses the [interactive replay](https://mertbasar0.github.io/ClawTrim/single.html) and cropped console frames from the operator-approved OpenClaw run `622ad2b8`. A scripted MCP client exercised five failure cases on a timed tool grant in `8b17a9e4`. Neither run is part of V5. Timing is compressed. An illustrated pointer follows the recorded decision. The film uses a locally synthesized Kokoro voice and an original score. [Transcript and production notes](Single-Use-Film.md) · [Recorded checks](single-use-checks.csv)

## Operator approval and automatic revocation

The [73-second film](https://mertbasar0.github.io/ClawTrim/#access) and [read-only dashboard replay](https://mertbasar0.github.io/ClawTrim/history.html) use one operator-approved OpenClaw run, separate from V5. The dashboard was captured in English using verified events. The film compresses waiting time and illustrates the recorded decision with a pointer. See [the three policy checks](temporary-access.csv) and [production notes](Temporary-Access.md#production-notes).

## V5 evaluation and film

The [100-second film](https://mertbasar0.github.io/ClawTrim/#v5) presents the recorded V5 evaluation using captures of the offline demo and graphics derived from supervisor events. It slows the decisions down for readability. The tool traces come from OpenShell. HTTP status comes from the MCP client. The film uses an original electronic score and a locally synthesized Kokoro voice. The DGX Spark is the prize the project is targeting. See [the evaluation notes](V5.md) for versions, scope, verification and the transcript.

## Assets and assistance

- The OpenClaw icon is the 2026.12.14 control UI favicon, distributed with its [MIT notice](../ui/OpenClaw-LICENSE).
- The local [Geist](../ui/fonts/geist-OFL.txt) and [JetBrains Mono](../ui/fonts/jetbrains-mono-OFL.txt) fonts came from the same package. Both use the SIL Open Font License. The single-file replay includes the notices.
- The original 96-second video shows the earlier dashboard with the Grafana icon from the unmodified test image. The distributed interface uses a ClawTrim chart drawing. Product names and marks identify the software being tested. ClawTrim is independent of Grafana Labs. See its [trademark policy](https://grafana.com/trademark-policy/).
- [Playwright](https://playwright.dev/) and Chromium captured the interface. The video uses an original score, [Kokoro](https://huggingface.co/hexgrad/Kokoro-82M) narration via [kokoro-onnx](https://github.com/thewh1teagle/kokoro-onnx), Skia graphics and [FFmpeg](https://ffmpeg.org/). Whisper assisted with timing and transcript checks.
- OpenAI Codex assisted with implementation, tests, visual design, the video and writing. The saved reports in the lab come from the local OpenClaw model sessions. The host independently scored those reports.

Third-party notices apply to their respective assets. No model weights, private OpenClaw state, mTLS keys or personal conversations are part of the experiment bundles.
