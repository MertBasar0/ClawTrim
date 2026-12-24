// A guess never changes the recorded decision or starts a new request.
const guesses = new Map();
let selectedCase = 0;

function challengeRounds() {
  const read = stage => history.find(e => e.stage === stage);
  const other = read("other"), repeat = read("repeat"), approved = read("during");
  const expired = operatorUnused.cases.find(c => c.id === "operator-expired");
  const final = expired.probes.find(p => p.stage === "after");
  const {receipt, gate} = expired;
  const routes = network.runs.flatMap(r => r.routes);
  const afterUse = network.runs.map(r => r.routes.find(p => p.stage === "spent"));
  const gaps = network.runs.map((r,i) => sec(r.revokingMs - afterUse[i].atMs));
  const direct = network.runs[0];
  const facts = event => {
    const check = op.probes.find(p => p.stage === event.stage);
    return [
      ["NVIDIA OpenShell", check.read.decision === "allow" ? "Tool allowed" : "Tool denied"],
      ["ClawTrim", (event.reason === "spent" ? "Spent" : "Wrong ID") + " · HTTP " + check.read.status],
      ["Grafana", (check.after - check.before) + " new history GETs"],
    ];
  };
  const operator = {source:"Operator approval · " + op.run, ttl:request.ttl};
  return [
    {
      ...operator, id:"retry", label:"Retry the read", mark:"restart", elapsed:gateAt(repeat),
      question:"Can OpenClaw read it twice?",
      situation:"You approved one history read on dashboard A. OpenClaw got the data and retries within the " + request.ttl + "-second window.",
      options:{openshell:"OpenShell blocks it", clawtrim:"ClawTrim blocks it", grafana:"The read succeeds"},
      answer:repeat.layer,
      why:"OpenShell still allowed the tool. ClawTrim consumed the grant before forwarding the first read. When the retry arrived, " +
        sec(request.ttl * 1000 - gateAt(repeat),1) + " remained on the clock and " + repeat.remaining + " reads were available.",
      facts:facts(repeat), links:[["See the retry","#operator/repeat"]],
    },
    {
      ...operator, id:"other", label:"Switch dashboards", mark:"compare", elapsed:gateAt(other),
      question:"Does the wrong ID spend the grant?",
      situation:"The operator approved A. OpenClaw asks for B before it reads A. What happens to the single use?",
      options:{keep:"B is denied. A keeps its read.", spent:"B is denied. The read is lost.", allow:"B gets the read."},
      answer:other.reason === "wrong-uid" && other.remaining === request.uses ? "keep" : other.reason,
      why:"ClawTrim checked the dashboard ID before consuming the grant. OpenClaw then read A successfully (HTTP " +
        approved.status + "). Grafana returned " + approved.versions.length + " verified revisions.",
      facts:facts(other), links:[["See the wrong ID","#operator/other"],["See A succeed","#operator/read"]],
    },
    {
      id:"network", label:"Connect directly", mark:"shield",
      source:"Scripted approval · Run 1 · " + direct.run.slice(-8), ttl:direct.ttl, elapsed:afterUse[0].atMs,
      question:"What comes back from the server?",
      situation:"After OpenClaw uses its read, a test client in the same sandbox tries the MCP server directly. Rollback hasn’t started.",
      options:{403:"HTTP 403", 200:"HTTP 200", tcp:"No HTTP response"},
      answer:denial(afterUse[0]) ? "tcp" : String(afterUse[0].http),
      why:"NVIDIA OpenShell stopped TCP before HTTP. The two post-use checks came " +
        gaps[0] + " and " + gaps[1] + " before rollback. Totals below cover all four stages in both runs.",
      facts:[
        ["NVIDIA OpenShell", routes.filter(denial).length + "/" + routes.length + " TCP attempts blocked"],
        ["Lab host", routes.reduce((n,r) => n + r.hostChecks,0) + " successful checks"],
        ["Grafana", routes.reduce((n,r) => n + r.historyDelta,0) + " direct history GETs"],
      ],
      links:network.runs.map((r,i) => ["Run " + (i+1) + " · " + r.run.slice(-8), "#network/spent/" + (i+1)]),
    },
    {
      id:"expiry", label:"Wait for expiry", mark:"hourglass",
      source:"Operator approval · " + expired.run, ttl:expired.request.ttl, elapsed:receipt.revoke_at_ms,
      question:"What happens at the deadline?",
      situation:"A separate " + expired.request.ttl +
        "-second grant expires while OpenClaw waits. The read is unused. What does the watchdog do?",
      options:{restore:"Start rollback", wait:"Wait for the agent to exit", extend:"Extend the unused grant"},
      answer:receipt.reason === "expired" && receipt.restored_hash === expired.request.policy_hash ? "restore" : receipt.reason,
      why:"The gate closed with " + Number(gate.spent) + " reads used. The watchdog confirmed the original OpenShell policy " +
        sec(receipt.rollback_ms,3) + " after rollback began. Two independent checks then tested the relay and the tool.",
      facts:[
        ["NVIDIA OpenShell", "Tool · HTTP " + final.read.status],
        ["ClawTrim", "Relay · HTTP " + expired.host.status],
        ["Grafana", (final.after - final.before) + " new history GETs"],
      ],
      links:[["See the deadline","#operator-expired/trigger"],["See both checks","#operator-expired/check"]],
    },
  ];
}

async function openChallenge() {
  const status = $("gameStatus");
  $("gameBoard").hidden = true;
  status.textContent = "Checking the recorded evidence…";
  try {
    if (!await verifyRecordings()) {
      status.textContent = "Evidence mismatch. Open an unmodified copy to play.";
      return;
    }
  } catch {
    status.textContent = "Browser verification unavailable. Open the offline file in a browser with Web Crypto or use HTTPS.";
    return;
  }
  if ($("game").hidden) return;
  status.textContent = "";
  $("gameBoard").hidden = false;
  playCase(selectedCase, false);
  if ($("game").getBoundingClientRect().top < 0) window.scrollTo(0,0);
}

function playCase(i, focus = true) {
  const rounds = challengeRounds();
  selectedCase = i;
  const item = rounds[i];
  const picked = guesses.get(item.id);
  const completed = guesses.size === rounds.length;
  const correct = r => guesses.get(r.id) === r.answer;
  const score = rounds.filter(correct).length;
  $("score").textContent = completed ? "Final score · " + score + "/" + rounds.length :
    score + " correct · " + guesses.size + "/" + rounds.length + " played";
  $("rounds").replaceChildren(...rounds.map((r,n) => {
    const done = guesses.has(r.id);
    const b = node("button", icon(done ? correct(r) ? "ok" : "close" : r.mark), r.label);
    b.dataset.caseId = r.id;
    b.setAttribute("aria-pressed", n === i);
    if (done) {
      b.className = correct(r) ? "rightGuess" : "wrongGuess";
      b.append(node("span", correct(r) ? " · correct" : " · missed"));
      b.lastChild.className = "sr";
    }
    b.onclick = () => playCase(n);
    return b;
  }));
  const remaining = Math.max(0, item.ttl - item.elapsed / 1000);
  $("seconds").textContent = remaining.toFixed(1);
  $("timeArc").setAttribute("stroke-dasharray", (remaining / item.ttl * 100) + " 100");
  $("caseSource").textContent = item.source;
  $("question").textContent = item.question;
  $("situation").textContent = item.situation;
  $("predictions").replaceChildren(...Object.entries(item.options).map(([key,label], n) => {
    const b = node("button", node("span", String(n + 1)), label);
    b.dataset.answer = key;
    if (picked) {
      b.disabled = true;
      if (key === item.answer || key === picked) {
        const match = key === item.answer;
        b.className = match ? "rightGuess" : "wrongGuess";
        b.firstChild.replaceChildren(icon(match ? "ok" : "close"));
        b.setAttribute("aria-label", label + (key === picked ? ", your choice" : "") + (match ? ", correct" : ", incorrect"));
      }
    }
    b.onclick = () => {
      if (guesses.has(item.id) || selectedCase !== i) return;
      guesses.set(item.id,key);
      playCase(i);
    };
    return b;
  }));
  $("reveal").hidden = !picked;
  if (picked) {
    $("result").className = correct(item) ? "rightGuess" : "wrongGuess";
    $("result").textContent = (correct(item) ? "Correct · " : "Missed · ") + item.options[item.answer];
    $("explanation").textContent = item.why;
    $("facts").replaceChildren(...item.facts.map(([name,value]) => node("div",node("span",name),node("strong",value))));
    $("proofLinks").replaceChildren(...item.links.map(([name,href]) => {
      const a = node("a",name,icon("arrow"));
      a.href = href;
      return a;
    }));
    $("advance").replaceChildren(completed ? "Play again · " + score + "/" + rounds.length + " correct" : "Next case",
      icon(completed ? "restart" : "arrow"));
    $("advance").onclick = () => {
      if (completed) guesses.clear();
      playCase(rounds.findIndex(r => !guesses.has(r.id)));
    };
  }
  if (focus) {
    const target = picked ? $("result") : $("question");
    target.focus({preventScroll:true});
    if (picked) $("advance").scrollIntoView({block:"nearest"});
    else if ($("rounds").getBoundingClientRect().top < 0) $("rounds").scrollIntoView({block:"start"});
  }
}
