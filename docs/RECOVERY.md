# What happens when the launcher stops?

**The NVIDIA OpenShell policy returned to its original three tools after both launcher interruptions.** When the gateway also stopped, ClawTrim could verify that the grant was unused and the temporary resources were gone. It could no longer confirm policy restoration.

[Inspect the redacted results](recovery.json) · [Read the recovery code](../lab/scope_guard.py) · [Review Docker ownership checks](../lab/scope_docker.py)

## Four runs with the same launcher code

A script approved one history read on one dashboard for up to 90 seconds. Each run used OpenClaw with local `gpt-oss:20b` and NVIDIA OpenShell 0.1.9. OpenShell blocked the first request. After approval, OpenShell allowed the tool through the relay, where ClawTrim rejected a different dashboard. The interruption tests stopped the launcher group as the agent began its turn for the approved dashboard.

| Run | Interruption | History reads reaching Grafana | OpenShell baseline | Task |
| --- | --- | ---: | --- | --- |
| `5929a5b3` | Launcher SIGKILL | 0 | Matched in 1,192.0 ms | Incomplete |
| `aac70de9` | Gateway SIGKILL, then launcher SIGTERM | 0 | Unverified | Incomplete |
| `0383c2a5` | Launcher SIGTERM | 0 | Matched in 1,180.4 ms | Incomplete |
| `c1353024` | None | 1 | Matched in 1,190.8 ms | Verified |

The clock runs from the start of rollback to confirmation of the original policy hash. The [watchdog](../lab/history_lease.py) recorded an unused grant in all three interruptions. Each partial record ends with two HTTP 403 responses. The JSON counts only completed probes, with `null` for unknown values.

In the uninterrupted run, the approved read returned 200. ClawTrim blocked the retry with **48.67 seconds left**. OpenShell blocked a fresh read after rollback. All five write probes returned 403. The agent found all three missing data sources before and after the grant, and the final policy had zero tool grants.

## What cleanup proves

The [supervisor](SINGLE-USE.md#if-the-launcher-stops) runs in a separate Linux session so the watchdog can finish before shutdown. After each run, the temporary directory was gone, the ports were free and the original Docker inventory matched. The gateway failure required direct Docker cleanup. We did not test host failure or simultaneous loss of the supervisor.

## Separate observations

- The [earlier trial](SINGLE-USE.md#fixed-prompt-trials) `09d1aa76` stopped unexpectedly with exit code 143 and required manual cleanup. Both grant use and rollback remain unknown.
- Two development pilots also stopped before spending the grant. `f7aa7718` restored the baseline in 1,195.3 ms. Gateway loss prevented verification in `adab06a6`.
- In a [model-free check](../lab/scope_verify.py), `9e9b78c3`, two overlapping requests reached Grafana under the tool-only policy. With the single-use relay, only one reached Grafana. The client intervals overlapped by 8.357 ms and 3.869 ms respectively. The check covered 21 probe groups and denied all 21 writes.

These experiments are separate from the 384 study sessions and the operator recordings. The public extract omits private transcripts and host identifiers. It summarizes the local audit and cannot independently replay the live system.
