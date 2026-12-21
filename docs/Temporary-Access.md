# ClawTrim | Human approval and automatic revocation with NVIDIA OpenShell

When an agent finishes a job, who takes its access away?

ClawTrim asks an operator for a temporary read permission and restores the original policy when the task ends. NVIDIA OpenShell enforces each tool call in the sandbox. Watch the same OpenClaw session try to read Grafana history before, during and after approval.

## Watch

[Watch the film](https://mertbasar0.github.io/ClawTrim/#access) · [Explore the dashboard replay](https://mertbasar0.github.io/ClawTrim/history.html) · [Run the live lab](HISTORY.md) · [Download the MP4](../demo/ClawTrim-OpenShell-Temporary-Access-EN.mp4)

The 73-second film includes English narration, open captions and eight chapters. The separate [English SRT](../demo/ClawTrim-OpenShell-Temporary-Access-EN.srt) is available for editing and accessible transcripts. Enabling it during normal playback may duplicate the captions.

| Time | Chapter |
| --- | --- |
| 00:00 | Who takes access away? |
| 00:07 | OpenShell blocks the history read |
| 00:20 | Human approval in ClawTrim |
| 00:29 | The temporary policy |
| 00:37 | Two verified Grafana revisions |
| 00:45 | Automatic revocation |
| 00:53 | The same agent tries again |
| 01:05 | ClawTrim and NVIDIA OpenShell |

## The recorded decision

The local dashboard recorded an operator approval on December 21, 2026 in run `5b2db206`. The operator responded after 28.731 seconds. The dashboard trusts the local operator and does not establish a named identity. The recording source is `dashboard`. The film uses no automated approval test.

The original three tools search dashboards, read panel queries and list data sources. Approval added `list_dashboard_versions` for the history of all dashboards visible inside the sandbox. The agent used it to retrieve two revisions of a synthetic rollout dashboard. The host verified the version numbers, messages, order and timestamps against Grafana.

ClawTrim began restoring the original policy on completion, 16.7091 seconds into a 90-second budget that included policy activation. Restoration was confirmed 1.1634 seconds after rollback began. The new policy version had the full original SHA-256 hash. A separate call from the same session then confirmed the denial. The agent retained its earlier answer.

| OpenShell decision time (UTC) | Policy | Read tools | History call | Grafana history GETs | Write probe |
| --- | --- | --- | --- | --- | --- |
| 23:16:58.339 | v22 | 3 | deny 403 | 0 | 403 |
| 23:17:41.826 | v23 | 4 | allow 200 | 1 | 403 |
| 23:17:58.093 | v24 | 3 | deny 403 | 0 | 403 |

The separate host-driven `create_folder` write probe was blocked in all three phases. A fresh run of the original diagnosis found the same three issues after rollback. The lab then removed all tool-call permissions during cleanup. These figures describe one recorded run.

## Production notes

The film replays the verified event log in the English ClawTrim dashboard. Timing is edited. Waiting periods are compressed, short results are held for legibility, and the animated pointer illustrates the recorded operator decision. The interface, rollout messages, policy versions and measurements come from the same run. The decision table combines OpenShell supervisor timestamps with the corresponding HTTP results and Grafana counters. The [accompanying CSV](temporary-access.csv) contains selected measurements and full policy hashes.

Produced locally with Chromium, Playwright, Skia and FFmpeg. English speech was synthesized with Kokoro. The score and interface sounds were composed for this film. Codex assisted with production. See [asset notices and credits](CREDITS.md).

## English transcript

When an AI agent finishes a job, who takes its access away? Watch ClawTrim do it with NVIDIA OpenShell.

OpenClaw needs the last two changes to a Grafana dashboard. Its three tools can diagnose broken panels, but none can read version history. OpenShell blocks the call. Nothing reaches Grafana.

ClawTrim asks a human to approve one more tool. It can read history across this sandbox. It can’t write. The operator approves a 90-second window.

NVIDIA OpenShell applies the policy, and the clock is ticking. The same agent tries again. This time, one request gets through.

Here’s the rollout. First a canary, then every region. Just 16.7 seconds into the window, the job is done.

ClawTrim starts rollback immediately. In 1.16 seconds, OpenShell confirms the original policy is back.

So what happens if the agent asks again? 403. Zero requests reach Grafana. Even during the grant, the write test stayed blocked. And the original task still finds the same three issues.

ClawTrim and NVIDIA OpenShell. Human approval. Automatic revocation.
