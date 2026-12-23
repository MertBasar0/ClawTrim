// Parallel views of separate scripted probes. Each pair has its own time origin.
const serialStages = ["other", "first", "repeat"];
const elapsed = (ns, places = 3) => (ns / 1e6).toFixed(places) + " ms";
const reads = probe => probe.after - probe.before;

function comparisonCase(id, experiment) {
  const pair = id === "concurrent";
  const {native, scoped, run} = experiment;
  const winner = scoped.pair.calls.findIndex(c => c.status === 200) + 1;
  const steps = pair ? [
    step("sent", "Dispatch", 0, "Two clients",
      "Two MCP clients requested dashboard A on separate connections. Each chart starts at its own first send."),
    step("overlap", "Overlap", 1, "Both in flight",
      "The shaded interval shows when both clients were waiting for a response. The two policies were tested separately."),
    step("results", "Responses", 2, "One use consumed",
      "Both clients asked for A. OpenShell allowed the tool in both tests. Only client " + winner + " used the single grant."),
  ] : [
    step("other", "Other ID", 1, "One use left",
      "The target was A. OpenShell allowed the history tool for B. ClawTrim rejected B without spending the grant."),
    step("first", "Read A", 2, "One use consumed",
      "Both paths returned the requested history for A. ClawTrim consumed its only use before forwarding the call."),
    step("repeat", "Retry A", 3, "Target read preserved",
      "The task needed one history read on A. A timed tool grant also let the client read B and repeat A."),
  ];
  const note = pair ?
    "Scripted MCP tests. The timed pair shared the earlier tool window. ClawTrim used a fresh grant for its pair. Client numbers identify connections." :
    "Scripted MCP clients in an isolated Grafana lab. These runs used separate grants from the 90 s operator recording. Replay time is compressed.";
  return {id, run, comparison:true, pair, experiment, steps, note, date:new Date(native.before.loaded),
    title:pair ? "Two clients. One grant." : "Three calls. One approved read."};
}

function statusLabel(call, visible) {
  const label = node("span", visible ? "HTTP " + call.status : "Pending");
  label.className = "http" + (visible ? call.status === 200 ? " success" : " denied" : "");
  return label;
}

function serialCalls(arm, count, scoped) {
  const labels = ["Other dashboard", "Approved dashboard", "Repeat read"];
  const rows = serialStages.map((key, i) => {
    const probe = arm[key], call = probe.calls[0], visible = i < count;
    const reason = {"wrong-uid":"Wrong ID", spent:"Use spent", allow:scoped ? "Forwarded" : "Allowed"};
    const row = node("div", node("code",probe.target), node("div", node("b",labels[i]),
      node("small", visible ? reason[call.reason] : "Waiting")), statusLabel(call,visible));
    row.dataset.stage = key;
    row.className = "call" + (visible ? "" : " pending");
    if (visible && !scoped && key !== "first") row.classList.add("extra");
    return row;
  });
  return rows;
}

// Both plots share a millisecond scale. The shaded band is the intersection of
// the client intervals, not a claim about simultaneous work on the server.
function pairPlot(probe, limit, count) {
  const ns = "http://www.w3.org/2000/svg";
  const plot = document.createElementNS(ns,"svg");
  plot.setAttribute("viewBox","0 0 1000 100");
  plot.setAttribute("preserveAspectRatio","none");
  plot.setAttribute("aria-hidden","true");
  function rect(x,y,width,height,style) {
    const r = document.createElementNS(ns,"rect");
    const attrs = {x:x * 1000 / limit, y, width:width * 1000 / limit, height, class:style};
    for (const [k,v] of Object.entries(attrs)) r.setAttribute(k,v);
    plot.append(r);
  }
  for (let tick=0; tick<limit; tick+=2e6) rect(tick,0,limit/500,100,"gridmark");
  const start = Math.max(...probe.calls.map(c => c.startNs));
  if (count >= 1) rect(start,0,probe.overlapNs,100,"common");
  const lanes = probe.calls.map((call,i) => {
    const y = 6 + i*50;
    const end = count === 1 ? start + probe.overlapNs : call.endNs;
    const style = count < 2 ? "waiting" : call.status === 200 ? "forwarded" : "refused";
    rect(call.startNs,y,count === 0 ? limit/180 : end-call.startNs,9,style);
    const times = elapsed(call.startNs) + (count === 2 ? " – " + elapsed(call.endNs) : " – …");
    return node("div", node("b","Client " + (i+1)), node("code",times), statusLabel(call,count === 2));
  });
  const labels = node("div", ...lanes);
  labels.className = "clients";
  const chart = node("div", plot, labels);
  chart.className = "timeline";
  const axis = node("div", node("span","0 ms"),
    node("strong",count ? elapsed(probe.overlapNs) + " overlap" : "Client start times"),
    node("span",elapsed(limit,0)));
  axis.className = "axis";
  return [chart,axis];
}

function renderComparison(view, s) {
  const {experiment, pair} = view;
  const arms = [experiment.native,experiment.scoped];
  const range = Math.max(...arms.flatMap(a => a.pair.calls.map(c => c.endNs)));
  const limit = Math.ceil(range / 2e6) * 2e6;
  const ended = !pair || s.key === "results";
  $("comparison").classList.toggle("paired", pair);
  for (const [i,arm] of arms.entries()) {
    const el = $(i ? "scopedArm" : "nativeArm");
    el.querySelector(".arm-heading p").textContent = i ?
      "A only · 1 use · " + comparison.gateTtl + " s limit" : "Timed tool access · " + comparison.ttl + " s limit";
    const body = el.querySelector(".calls");
    body.replaceChildren(...(pair ? pairPlot(arm.pair,limit,s.count) : serialCalls(arm,s.count,i === 1)));
    const first = pair ? arm.pair : arm.other;
    const last = pair ? arm.pair : arm[s.key];
    const n = last.after - first.before;
    el.querySelector(".counter code").textContent = first.before + " → " + (ended ? last.after : "…");
    el.querySelector(".counter strong").textContent = ended ? n + (n === 1 ? " GET" : " GETs") : "Pending";
  }
  $("comparisonHeading").textContent = pair ? "Did the calls overlap?" : "Who enforced the limit?";
  $("comparisonSummary").textContent = pair ?
    "The calls overlapped for " + elapsed(experiment.native.pair.overlapNs) +
    " with timed access and " + elapsed(experiment.scoped.pair.overlapNs) +
    " with ClawTrim. Each chart starts at its first send." :
    "OpenShell set a " + comparison.ttl + " s tool limit on both paths. ClawTrim allowed one read of A within " +
    comparison.gateTtl + " s.";
  $("guardrails").textContent = pair ?
    "ClawTrim blocked the retry · HTTP " + experiment.scoped.retry.calls[0].status + " · OpenShell blocked every write." :
    "OpenShell blocked reads before and after access, and all write probes.";
  const link = $("switchView");
  link.href = pair ? "#compare" : "#concurrent";
  link.replaceChildren(pair ? "Compare access" : "See concurrent reads", icon("arrow"));
}

function inspectComparison(view, part, line) {
  const {experiment, pair} = view;
  part(node("p", "Scripted MCP · " + experiment.run + " · " + $("date").textContent + " UTC · " + comparison.openshell),
    line("Target A", experiment.A), line("Other dashboard B",experiment.B),
    line("Tool",comparison.tool), line("Tool limit",comparison.ttl + " s on both paths"),
    line("ClawTrim limit","1 read · " + comparison.gateTtl + " s"),
    node("p",view.note));
  if (pair) {
    part(node("h3","Client timing"),
      node("p","Each pair starts at its earliest client send. Overlap equals the earlier finish minus the later start. This measures client calls in flight. OpenShell times are shown in log order, without assigning them to clients."));
  }
  const arms = [["NVIDIA OpenShell",experiment.native], ["OpenShell + ClawTrim",experiment.scoped]];
  for (const [title,arm] of arms) {
    const stages = pair ? ["pair"] : serialStages;
    part(node("h3",title),
      line("HTTP",stages.flatMap(k => arm[k].calls.map(c => c.status)).join(" / ")),
      line("Grafana GETs", stages.reduce((n,k) => n + reads(arm[k]),0)));
    if (pair) {
      const calls = arm.pair.calls;
      part(line("Overlap starts", elapsed(Math.max(...calls.map(c => c.startNs)),6)),
        line("Overlap ends",elapsed(Math.min(...calls.map(c => c.endNs)),6)),
        line("Client overlap",elapsed(arm.pair.overlapNs,6)));
      if (arm === experiment.scoped) {
        const ordered = calls.map((c,j) => ({...c, client:j+1})).sort((a,b) => a.gateNs - b.gateNs);
        for (const c of ordered) part(line("Client " + c.client + " · " + c.reason,elapsed(c.gateNs,6)));
      }
    }
  }
  part(node("h3","All measured probes in order"),
    node("p","Client and gate offsets start at the first send of each probe. Each GET delta covers only that probe."));
  for (const [title,arm] of arms) {
    // Keep the original order. The timed rollback follows the pair. The
    // single-use pair has a new grant after the serial grant was restored.
    const labels = {before:"Baseline", other:"Other dashboard", first:"Approved dashboard",
      repeat:"Repeat", pair:"Concurrent reads", retry:"Retry after pair",
      after:"After rollback", restored:"After pair rollback"};
    for (const [key,p] of Object.entries(arm)) {
      part(node("h3",title + " · " + labels[key] + " · v" + p.version),
        node("code",p.hash), line("CONFIG:LOADED",stamp(p.loaded)),
        line("OpenShell · " + p.decision, p.readAt.map(stamp).join(" / ")));
      p.calls.forEach((c, j) => {
        const client = p.calls.length === 1 ? "Dashboard " + p.target : "Client " + (j+1) + " · " + p.target;
        if (p.calls.length === 2) part(line("Send → finish", elapsed(c.startNs,6) + " → " + elapsed(c.endNs,6)));
        if (c.gateNs !== null) part(line("ClawTrim · " + c.reason, elapsed(c.gateNs,6)));
        part(line(client,c.layer + " · HTTP " + c.status));
      });
      part(line("Grafana GET counter",p.before + " → " + p.after),
           line(comparison.writeTool,stamp(p.writeAt) + " · " + p.writeDecision + " · HTTP " + p.write));
    }
  }
}
