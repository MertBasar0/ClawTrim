# ClawTrim · One dashboard. One read.

**What can an agent do with 90 seconds of access?** Watch NVIDIA OpenShell enforce the tool and network policy while ClawTrim limits the agent to one dashboard and one history read.

## Watch and explore

[Watch the 101-second film](https://mertbasar0.github.io/ClawTrim/#single) · [Try the interactive replay](https://mertbasar0.github.io/ClawTrim/single.html) · [MP4](../demo/ClawTrim-OpenShell-Single-Use-EN.mp4) · [English subtitles](../demo/ClawTrim-OpenShell-Single-Use-EN.srt) · [Run the isolated lab](SINGLE-USE.md#run-locally)

The film includes synthesized English narration, open captions and 17 chapters. The separate SRT is for editing. Loading both can duplicate the captions.

| Time | Chapter |
| --- | --- |
| 00:00.000 | How many reads in 90 seconds? |
| 00:07.372 | NVIDIA OpenShell blocks the first call |
| 00:16.282 | An operator chooses Allow once |
| 00:25.577 | The wrong dashboard |
| 00:31.622 | One read and two revisions |
| 00:40.672 | A retry with time left |
| 00:47.558 | Restoring the OpenShell policy |
| 00:55.851 | Five attempts, one read |
| 00:59.934 | Five scripted tests of timed access |
| 01:06.146 | Request declined |
| 01:09.468 | Late approval |
| 01:12.734 | Task error |
| 01:16.149 | Grant expired |
| 01:19.661 | Owner process lost |
| 01:24.772 | Five final denials |
| 01:29.348 | Verify both recordings offline |
| 01:33.922 | ClawTrim and NVIDIA OpenShell |

## Operator run 622ad2b8

The local console recorded an approval on December 22, 2026. The same OpenClaw session attempted five history reads against two synthetic Grafana dashboards. NVIDIA OpenShell restricted the sandbox to the ClawTrim relay and denied a separate direct connection to the upstream MCP service. The relay checked the dashboard ID and consumed the grant before sending the permitted request. This limits the sandbox to at most one forwarded read. The local console trusts the operator without independently verifying their identity.

| Attempt | OpenShell tool decision | ClawTrim | HTTP | Grafana GETs |
| --- | --- | --- | ---: | ---: |
| Before approval | Deny | — | 403 | 0 |
| Other dashboard | Allow | Wrong ID | 403 | 0 |
| Approved dashboard | Allow | Allow once | 200 | 1 |
| Repeat | Allow | Already used | 403 | 0 |
| After rollback | Deny | — | 403 | 0 |

The agent reported two revisions. A canary release was followed by promotion to all regions. Both matched the host reference. Five separate write probes returned 403. The replay showed 52.7 seconds remaining at the repeat check. Rollback began 37.731 seconds into the budget. The original policy hash was confirmed 1.170 seconds later. The earlier diagnostic task still found all three issues.

## Scripted controls 8b17a9e4

A separate sandbox used a scripted responder and an MCP client on December 21, 2026. These five cases exercise a temporary tool grant. The operator run above tests the single-use restriction.

| Case | Read during grant | Rollback started | Time to restore | Final HTTP | Final GETs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Request declined | No grant | — | — | 403 | 0 |
| Late approval | No grant | — | — | 403 | 0 |
| Task error | 200 | 2.305 s | 1.165 s | 403 | 0 |
| Grant expired | 200 | 8.003 s | 1.164 s | 403 | 0 |
| Owner process lost | 200 | 2.336 s | 1.173 s | 403 | 0 |

The [access log](single-use-checks.csv) lists the measured calls and policy hashes. Grafana GET counts are changes measured around each history check. Host reference reads occur outside those intervals.

## Check the recordings offline

Open [the standalone HTML](../demo/single.html) from a local checkout. Choose **Inspect trace** to see a policy hash and UTC timestamps. **Verify evidence** checks the two recordings in the film and the additional [scripted comparisons](SINGLE-USE.md#compare-access-and-replay-concurrent-reads), [unused grants](SINGLE-USE.md#unused-grants) and [network audit](../demo/single.html#network). The interactive replay also lets you follow two later operator decisions through [agent exit](../demo/single.html#operator-exit) and [expiry while waiting](../demo/single.html#operator-expired). For the full HTML and data check, run this command from the root of this repository.

```bash
python3 -B -m lab.export_single --check
```

Use Python 3.12 or the equivalent `python` command on Windows. This offline check requires only Python's standard library. It validates six extracts covering nine runs and compares the HTML with a fresh build in memory. It cannot authenticate the host or reconstruct private transcripts. See [the verification guide](SINGLE-USE.md#verify-the-recordings) for the difference between the offline check and a local archive audit.

## Production

The video uses the unmodified English replay and cropped frames from the recorded operator console. It compresses waiting periods. The pointer, outlines, timers and motion graphics illustrate recorded observations. The duration of an illustration does not measure runtime latency. These runs are separate from the frozen V5 study.

The film uses local Chromium and Playwright captures, Skia animation, Kokoro English speech, an original electronic score and FFmpeg encoding. Whisper assisted with speech checks. Codex assisted with production. See [credits and asset notices](CREDITS.md).

## Transcript

Give an agent 90 seconds. How many reads can it make? With ClawTrim and NVIDIA OpenShell, just one.

OpenClaw needs the last two changes to a Grafana dashboard. NVIDIA OpenShell blocks the history tool. Nothing reaches Grafana.

An operator approves one read on this dashboard, for up to 90 seconds. OpenShell enables the tool, but blocks the direct route around ClawTrim.

Now the agent tries a different dashboard. ClawTrim rejects it. The one read is still available.

On the right dashboard, ClawTrim spends the grant before forwarding the call. Both revisions match Grafana. First a canary, then every region.

Over 50 seconds left. Can the agent read it again? No. The tool is still open, but the grant is spent.

ClawTrim restores the original policy in 1.17 seconds. On a fresh attempt, OpenShell blocks the tool again. Five attempts. One read. Every write test was blocked.

What happens when things go wrong? Five separate, scripted tests check temporary access to the tool.

The request is declined. The policy stays put. Approval comes too late. ClawTrim ignores it.

The task fails after a read. Rollback starts early. The grant expires. The watchdog takes the tool away. Even if the process holding the grant exits, the watchdog restores the policy.

OpenShell blocked all five final reads. None reached Grafana. Replay every case offline. Check both recordings with one command.

ClawTrim and NVIDIA OpenShell. One dashboard. One read.
