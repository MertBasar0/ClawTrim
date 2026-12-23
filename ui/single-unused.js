// Each operator decision has its own run. The scripted pair shares one lab.
function unusedCase(item, recording) {
  const {id, request:r, receipt, gate, probes, agent} = item;
  const operator = recording.mode === "dashboard";
  const {uid, other, run, cleanup} = operator ? item : recording;
  const exit = receipt.reason === "agent-exit";
  const start = Date.parse(receipt.started);
  const steps = [
    step("request", "Request", 1, "Awaiting approval",
      "NVIDIA OpenShell blocked the first read. ClawTrim requested one history read for " + uid + ".", Date.parse(r.requested)),
    step("approval", operator ? "Approval" : "Arm", 1, "Grant active", operator ?
      "The operator approved one read of " + uid + " for up to " + r.ttl + " seconds. ClawTrim armed the gate." :
      "A scripted approval enabled the history tool. ClawTrim armed one read for " + uid + " while OpenClaw waited.",
      start + gate.armedMs),
    step("other", "Other ID", 2, "One use left",
      "OpenShell allowed the tool. ClawTrim blocked the other dashboard (" + other + ") and kept the read available.",
      start + gate.events[0].atMs),
  ];
  if (operator) {
    steps.push(step("wait", "Wait", 2, "Agent waiting",
      "OpenClaw entered a wait command without reading the approved dashboard. The host watched the agent and the deadline.",
      start + agent.readyMs));
  }
  steps.push(
    step("trigger", exit ? "Exit" : "Expiry", 2, "Revoking", exit ?
      "The OpenClaw process exited. The watchdog immediately began rollback with one read unused." :
      "The deadline passed while OpenClaw was still waiting. ClawTrim closed access with one read unused.",
      Date.parse(receipt.revoking)),
    step("revoke", "Restore", 2, "Access revoked",
      "The watchdog confirmed the original OpenShell policy hash. " + (exit ?
        "The agent had already exited." : "The agent was still waiting."), Date.parse(receipt.revoked)),
    step("check", "Recheck", 3, "Access revoked", (exit ?
      "OpenClaw exited with one read unused." : "The grant expired while OpenClaw waited.") +
      " ClawTrim and NVIDIA OpenShell each blocked a fresh read of the approved dashboard.", Date.parse(probes.at(-1).write.at))
  );
  const title = operator ? (exit ? "OpenClaw exits early" : "Access expires while OpenClaw waits") :
    (exit ? "Agent exits before reading" : "Grant expires before use");
  return {id, run, operator, recording, uid, other, cleanup, unused:true, exit, item, probes, steps,
    date:new Date(r.requested), title,
    baseline:r.policy_hash, version:r.version,
    note:operator ?
      "OpenClaw tested history access. The host checked writes separately. Replay compresses the time between recorded events." :
      "OpenClaw ran one wait command in the sandbox. A scripted MCP client tested history access and create_folder separately. Replay timing is compressed."};
}

// All positions use the grant's monotonic clock, including policy activation.
// A watchdog wakeup after expiry is shown at the limit, with the exact time below.
function clockBar(gate, ms) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg","svg");
  svg.setAttribute("viewBox","0 0 1000 24");
  svg.setAttribute("preserveAspectRatio","none");
  svg.setAttribute("aria-hidden","true");
  function rect(cls, x, width, y=7, height=10) {
    const el = document.createElementNS(svg.namespaceURI,"rect");
    for (const [key,value] of Object.entries({class:cls,x,width,y,height})) el.setAttribute(key,value);
    svg.append(el);
  }
  const pos = t => Math.min(1000, 1000*t/gate.deadlineMs);
  rect("budget",0,1000);
  rect("elapsed",0,pos(ms));
  for (let x=100; x<1000; x+=100) rect("tick",x,2);
  if (ms >= gate.armedMs) rect("armed",pos(gate.armedMs)-2,4,0,24);
  if (ms > gate.armedMs) rect("pointer",Math.min(996,pos(ms)-2),4,0,24);
  $("clockBar").replaceChildren(svg);
}

function renderUnused(view, s, show) {
  const {request:r, receipt, gate, agent} = view.item;
  const pending = s.key === "request", restored = s.key === "revoke" || s.key === "check";
  const triggered = restored || s.key === "trigger";
  const ms = pending ? 0 : triggered ? receipt.revoke_at_ms :
    s.key === "wait" ? agent.readyMs : s.key === "other" ? gate.events[0].atMs : gate.armedMs;
  const spent = gate.events.filter(e => e.atMs <= ms && e.result === "allow").length;
  $("usedCount").textContent = pending ? "—" : spent + " / " + r.uses;
  $("grantState").textContent = pending ? "No access yet" : restored ? "No access left" :
    triggered ? "Revoking" : "1 read available";
  $("clockStatus").textContent = pending ? "Awaiting approval" : ms >= gate.deadlineMs ? "Deadline reached" :
    sec(gate.deadlineMs - ms) + (triggered ? " early" : " left");
  $("limit").textContent = r.ttl + " s limit";
  $("armTime").textContent = pending ? "—" : sec(gate.armedMs,4);
  $("revokeTime").textContent = triggered ? sec(receipt.revoke_at_ms,4) : "—";
  $("closeTime").textContent = triggered ? sec(gate.closedMs,4) : "—";
  clockBar(gate,ms);
  // At the final check both processes have exited. Keep their different states
  // at rollback visible, alongside the actual host exit times in the trace.
  if (view.operator && triggered) {
    show("At rollback", view.exit ? "Exited" : "Waiting");
  } else {
    const exited = view.exit && triggered || s.key === "check";
    const running = view.operator && (s.key === "approval" || s.key === "other");
    show("OpenClaw", exited ? "Exited" : pending ? "—" : running ? "Running" : "Waiting");
  }
  show("OpenShell", "v" + (restored ? receipt.restored_version : pending ? r.version : receipt.version));
  show("Restored in", restored ? sec(receipt.rollback_ms,4) : "—");
  show("Grafana", view.probes.slice(0,s.count).reduce((n,p) => n + reads(p),0) + " GETs");
}

function unusedOutcome(view, s, outcome) {
  const {receipt, host} = view.item;
  const done = s.key === "revoke" || s.key === "check";
  const message = done ?
    "Policy v" + view.version + " → v" + receipt.version + " → v" + receipt.restored_version + " · Original hash restored" :
    "Requested scope · One read of " + view.uid;
  const link = node("a", view.exit ? "See expiry" : "See agent exit", icon("arrow"));
  link.id = "switchUnused";
  link.href = "#" + view.recording.cases.find(c => c.id !== view.id).id;
  const gate = s.key === "check" ? " · Gate closed · HTTP " + host.status : "";
  const diagnosis = s.key === "check" && view.operator ? " · Findings " + view.item.diagnosis.join(" → ") : "";
  outcome.replaceChildren(icon(done ? "ok" : "shield"),node("span",message + gate + diagnosis),link);
}

function inspectUnused(view, part, line) {
  const {request:r, receipt, gate, agent, host} = view.item;
  const offset = ms => "+" + ms + " ms";
  part(node("h3",view.title), node("p",view.note),
    line("OpenClaw",view.recording.model), line("NVIDIA OpenShell",view.recording.openshell.split(" ").at(-1)));
  if (view.operator) {
    part(line("Operator decision",r.decision + " via " + r.source),
      line("OpenClaw archive",view.item.execs + " sandbox commands"),
      line("Diagnosis before → after",view.item.diagnosis.join(" → ") + " findings"));
  }
  part(line("Approved dashboard",view.uid), line("Other dashboard",view.other),
    line("Scope",r.uses + " read · " + r.ttl + " s"),
    line("Request → approval",stamp(r.requested) + " → " + stamp(r.decided)),
    line("Timer started",stamp(receipt.started) + " UTC"),
    line("Tool enabled",stamp(receipt.granted) + " UTC"),
    node("h3","Time from the start of the grant clock"),
    line("Shared deadline",offset(gate.deadlineMs)), line("Gate armed",offset(gate.armedMs)),
    line("ClawTrim · " + gate.events[0].result,offset(gate.events[0].atMs)),
    line("Rollback trigger",receipt.reason), line("Rollback began",offset(receipt.revoke_at_ms)),
    line("Gate closed",offset(gate.closedMs)), line("Use spent",gate.spent ? "Yes" : "No"),
    line("Time to restore",receipt.rollback_ms + " ms"), line("Restored at",stamp(receipt.revoked) + " UTC"),
    node("h3","OpenClaw process"));
  if (view.operator) {
    part(line("Process monitoring began",offset(agent.boundMs)), line("Wait began",offset(agent.readyMs)));
    if (view.exit) part(line("Watchdog observed exit",offset(agent.watcherExitMs)));
  }
  part(line("Wait released",offset(agent.releaseMs)), line("Host observed exit",offset(agent.exitMs)),
    line("Exit code",agent.exitCode),
    node("p",view.exit ?
      "The watchdog observed the agent exit through a Linux process descriptor. The host recorded the exit independently." :
      "The agent waited through the deadline and policy restoration. The host then released the wait command."),
    node("h3","Independent host check"),
    node("p","The host tested the gate directly before the final sandbox probe. OpenShell blocked that sandbox probe before it reached the gate."),
    line(host.uid,"ClawTrim · " + host.reason + " · HTTP " + host.status),
    line("Host checked at",offset(host.checkedMs)),
    line(view.operator ? "Sandbox cleanup" : "Lab cleanup after both tests",
      "v" + view.cleanup.version + " · " + view.cleanup.grants + " tool grants"));
}
