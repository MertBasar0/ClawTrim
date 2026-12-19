# ClawTrim | Half the permissions. Same diagnosis?

Can OpenClaw still find every broken Grafana panel when we take away half its read permissions?

ClawTrim tests all 64 combinations of six MCP read tools for one Grafana workflow. NVIDIA OpenShell enforces each policy on real traffic. Three tools are enough, and all 22 smaller sets fail. OpenClaw then finds every missing data source reference on the original dashboards and a fresh set.

Watch the last session at 0:55. Four reads succeed. The same agent tries to create a folder, and OpenShell blocks the write with HTTP 403. Both requests use the same MCP endpoint. Grafana's observed state stays unchanged.

## Chapters

- 0:00 — How much access does OpenClaw need?
- 0:08 — Find the broken Grafana panels
- 0:23 — Test all 64 combinations
- 0:34 — What changes between trials 12 and 31?
- 0:48 — Verify the smaller policy on fresh dashboards
- 0:55 — Four reads and a blocked write
- 1:07 — Inspect the OpenShell supervisor log
- 1:16 — Check the diagnosis against Grafana
- 1:25 — Export the verified YAML

## Recording notes

This is an edited, accelerated replay of the December 19 verified lab run. The browser capture uses ClawTrim's English dashboard and includes enlarged excerpts from the agent transcript, OpenShell log and policy. The dashboards and data sources are test fixtures. Four OpenClaw sessions used the local gpt-oss:20b model. The optimizer replayed a fixed workload to compare permission sets. The explicit write denial remained in place throughout.

The video has English open captions, a locally synthesized English voiceover using Kokoro and an original instrumental score. The SRT file is a matching accessibility track. The interface uses the project's [local assets](../docs/CREDITS.md).

[Search results](../evidence/20261219T001501Z-agent-5ac01e/summary.json) · [Agent commands](../evidence/20261219T001858Z-demo-5aa9a1/demo-A-agent.json) · [Supervisor decisions](../evidence/20261219T001858Z-demo-5aa9a1/demo-A-verification.json) · [Verified policy](../evidence/20261219T001858Z-demo-5aa9a1/verified-policy.yaml)
