// The test harness and the agent share a sandbox. Only the agent uses the relay.
const routeNames = {before:"Before approval", armed:"Grant active", spent:"Grant spent", after:"After rollback"};
const turnNames = {before:"Before approval", other:"Wrong dashboard", during:"Approved read",
  repeat:"Repeat read", after:"After rollback"};
const denial = route => route.reason === "transparent_tcp_policy_denied" && route.http === null;
const elapsedLabel = ms => sec(ms,3).replace("-", "−");

function networkCase(run) {
  const [, armed, spent] = run.routes;
  const [first, other, allowed, retry, last] = run.turns;
  const start = Date.parse(run.startedUtc);
  const all = network.runs.flatMap(r => r.routes);
  const steps = [
    step("before", "Before", 1, "Baseline",
      "OpenShell refused the sandbox’s direct connection. Its tool policy also blocked OpenClaw’s first history request.", first.atMs),
    step("armed", "Armed", 1, "One use left",
      "A scripted approval opened one read on A. OpenShell still denied a direct connection to the MCP server.", armed.atMs),
    step("other", "Other ID", 2, "One use left",
      "OpenShell allowed the history tool. ClawTrim rejected dashboard B and kept the one use for A.", other.atMs),
    step("read", "Read A", 3, "Grant spent",
      "ClawTrim spent the grant before forwarding the request. OpenClaw read the approved history exactly once.", allowed.atMs),
    step("spent", "After use", 3, "Grant spent",
      "The same temporary policy was still active. OpenShell blocked another direct connection before rollback began.", spent.atMs),
    step("repeat", "Retry", 4, "Grant spent",
      "OpenClaw retried A through the relay. ClawTrim refused the second read. The Grafana counter did not increase.", retry.atMs),
    step("check", "Restored", 5, "Policy restored",
      "NVIDIA OpenShell blocked " + all.filter(denial).length + "/" + all.length +
      " direct connections across both runs. ClawTrim let one approved history read reach Grafana per run.", last.atMs),
  ];
  return {
    id:"network", network:run, run:run.run.slice(-8), title:"One read. No direct connections.",
    date:new Date(start), steps:steps.map(s => ({...s, atMs:s.time, time:start + s.time})),
    note:"The test harness probed the MCP server from OpenClaw’s sandbox. OpenClaw made the dashboard calls. Replay time is compressed.",
  };
}

function renderNetwork({network:run}, s) {
  const routes = run.routes.filter(r => r.atMs <= s.atMs);
  const turns = run.turns.slice(0, s.count);
  const rows = run.routes.map(r => {
    const measured = r.atMs <= s.atMs;
    const status = !measured ? "Pending" : denial(r) ? "Blocked" : "Unexpected";
    const name = node("div", node("b", routeNames[r.stage]),
      node("small", measured ? "Policy v" + r.version + " · " + elapsedLabel(r.atMs) : "Awaiting check"));
    const badge = node("span", status);
    badge.className = "http" + (measured && denial(r) ? " denied" : "");
    const row = node("div", icon("deny"), name, badge);
    row.dataset.stage = r.stage;
    row.className = "network-row" + (measured ? "" : " pending");
    return row;
  });
  $("routeRows").replaceChildren(...rows);
  $("turnRows").replaceChildren(...run.turns.map(t => {
    const measured = t.atMs <= s.atMs;
    const layer = {openshell:"OpenShell", clawtrim:"ClawTrim", grafana:"Grafana"}[t.layer];
    const text = node("div", node("b", turnNames[t.stage]),
      node("small", measured ? layer + " · " + elapsedLabel(t.atMs) : "Awaiting call"));
    const row = node("div", node("code",t.target), text, statusLabel({status:t.http}, measured));
    row.dataset.stage = t.stage;
    row.className = "network-row" + (!measured ? " pending" : t.historyDelta ? " allowed" : "");
    return row;
  }));
  $("directTotal").textContent = routes.filter(denial).length + "/" + routes.length;
  $("relayTotal").textContent = turns.reduce((n,t) => n + t.historyDelta, 0);
  const [, armed, spent] = run.routes;
  const events = [
    ["TCP denied", armed.atMs, "blocked"], ["Read allowed", run.spentMs, "read"],
    ["TCP denied", spent.atMs, "blocked"], ["Rollback began", run.revokingMs, "rollback"],
  ];
  $("networkTimes").replaceChildren(...events.map(([label,at,color]) => {
    const reached = s.atMs >= at;
    const mark = node("div", node("span",reached ? label : "Pending"), node("code", reached ? elapsedLabel(at) : "—"));
    mark.className = reached ? color : "pending";
    return mark;
  }));
  const finding = $("networkFinding");
  const checks = routes.reduce((n,r) => n + r.hostChecks, 0);
  const gap = run.revokingMs - spent.atMs;
  if (s.atMs >= run.revokingMs) {
    finding.replaceChildren("The second TCP denial under policy v" + armed.version + " came ", node("strong",sec(gap)),
      " before rollback began.");
  } else if (s.atMs >= spent.atMs) {
    finding.replaceChildren("OpenShell blocked the connection ", node("strong",sec(spent.atMs - run.spentMs)),
      " after the read. Policy v" + spent.version + " was still active.");
  } else {
    finding.replaceChildren("Times are relative to the start of the " + run.ttl + " s grant budget. A TCP denial produces no HTTP response.");
  }
  const message = node("div", ...finding.childNodes);
  finding.replaceChildren(message, node("span", icon("ok"), "Host checks " + checks + "/" + (2 * routes.length)));
}

function inspectNetwork({network:run}, part, line) {
  part(node("p", "Run " + run.run + " · OpenClaw · scripted approval · full recording"),
       line("Model",network.model), line("Archived sandbox commands",run.archivedExecs),
       line("Grant budget", run.ttl + " s from " + run.startedUtc),
       line("Grant opened", elapsedLabel(run.openedMs)), line("Use consumed", elapsedLabel(run.spentMs)),
       line("Rollback began", elapsedLabel(run.revokingMs)), line("Policy restored", elapsedLabel(run.restoredMs)),
       line("Rollback duration", run.rollbackMs + " ms"),
       node("h3","NVIDIA OpenShell " + network.openshell + " · Direct MCP checks"),
       node("p","The harness sent MCP initialize from the same sandbox. The lab host reached the server immediately before and after each check. A TCP denial prevented an HTTP exchange."));
  for (const r of run.routes) {
    part(node("h3",routeNames[r.stage] + " · v" + r.version), node("code",r.hash),
      line("OpenShell event",r.utc), line("NET:OPEN",r.reason),
      line("HTTP response",r.http === null ? "None" : r.http),
      line("Host checks passed",r.hostChecks), line("History GETs",r.historyDelta));
  }
  part(node("h3","OpenClaw · list_dashboard_versions"),
    node("p","A is the approved dashboard. B is a second dashboard. Times show the OpenShell tool denial or ClawTrim decision relative to the start of the grant budget."));
  for (const t of run.turns) {
    part(line(t.target + " · " + turnNames[t.stage] + " · " + elapsedLabel(t.atMs),
      t.reason + " · HTTP " + t.http + " · GET " + t.historyDelta));
  }
  part(line("Separate create_folder tests",run.turns.filter(t => t.write === 403).length + " blocked"),
    line("Diagnostic findings",run.diagnosis.join(" → ")),
    node("p","The checks cover the recorded MCP endpoint in two isolated labs. No network connections are made during replay."));
}
