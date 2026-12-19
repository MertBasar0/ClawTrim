"""Check native MCP enforcement, live reload and independent Grafana state."""
import datetime, hashlib, json, os, pathlib, subprocess, time, urllib.request, ipaddress

lab = pathlib.Path(os.environ["LAB"])
run = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
out = pathlib.Path("evidence") / run
out.mkdir(parents=True, exist_ok=False)

def check(ok, detail):
    if not ok:
        raise RuntimeError(detail)

def cmd(*args):
    return subprocess.check_output(args, text=True, timeout=210).strip()

def address(name):
    data = json.loads(cmd("docker","inspect",name))[0]
    networks = data["NetworkSettings"]["Networks"]
    check(list(networks)==["clawtrim-test"] and data["State"]["Running"], "Unexpected test network")
    addr = ipaddress.ip_address(networks["clawtrim-test"]["IPAddress"])
    check(addr.is_private and addr.version==4, "Expected a private Docker IP")
    return str(addr)

def save(name, value):
    (out/name).write_text(json.dumps(value,indent=2)+"\n")

def grafana(path):
    with urllib.request.urlopen(f"http://{graf}:3000/api/{path}",timeout=8) as resp:
        return json.load(resp)

def snapshot():
    return {"folders": sorted(x["title"] for x in grafana("folders")),
            "dashboard":grafana("dashboards/uid/clawtrim-checkout")["dashboard"]}

def parse(text):
    return {x["action"]:x for x in map(json.loads,text.splitlines())}

def content(resp):
    check(resp["status"]==200, str(resp))
    result=resp["payload"]["result"]
    check(not result.get("isError"), str(result))
    return json.loads(result["content"][0]["text"])

def logs():
    return cmd("openshell","logs",name,"--source","sandbox","-n","1500").splitlines()

def identity():
    info=json.loads(cmd("openshell","sandbox","get",name,"-o","json"))
    check(info["phase"]=="Ready" and info["annotations"].get("openclaw.ai/creation-source"), "OpenClaw sandbox expected")
    return {key:info[key] for key in ("id","name","main_process_instance_id","main_process_started_at_ms","restart_count","created_at")}

def effective():
    return json.loads(cmd("openshell","policy","get",name,"--full","--output","json"))

def apply(path):
    cmd("openshell","policy","set",name,"--policy",str(path),"--wait","--timeout","60")
    policy=effective()
    check(policy["status"]=="effective" and policy["active_version"]==policy["version"],"Pending policy")
    return policy

def probe(stage, restricted):
    before=set(logs())
    policy=apply(narrow if restricted else broad)
    save(stage+"-effective.json",policy)
    check(identity()==initial,"Sandbox restarted")
    title="ClawTrim-Forbidden-"+run
    events=parse(cmd("node","lab/backend.mjs",f"python3 - {ip} {title}","lab/probe.py"))
    save(stage+"-client.json",events)
    check(events["initialize"]["status"]==200 and events["notifications/initialized"]["status"]==202,"Handshake failed")
    check(set(events["tools/list"]["payload"]["tools"])==set(tools),"Missing MCP tools")
    check(any(x["uid"]=="clawtrim-checkout" for x in content(events[tools[0]])["dashboards"]),"Wrong dashboard")
    expected=["allow","deny","deny" if restricted else "allow"]
    for tool,verdict in zip(tools,expected):
        r=events[tool]
        if verdict=="deny":
            check(r["status"]==403 and r["payload"].get("error")=="policy_denied" and r["payload"].get("layer")=="l7",str(r))
    if not restricted:
        check(content(events[tools[2]])[0]["datasource"]["uid"]=="metrics-missing","Expected the seeded panel")
    for _ in range(24):
        lines=[x for x in logs() if x not in before and ("engine:l7-mcp" in x or "CONFIG:LOADED" in x)]
        if sum("rule_methods=tools/call" in x for x in lines)>=3: break
        time.sleep(.4)
    (out/(stage+"-openshell.log")).write_text("\n".join(lines)+"\n")
    for tool,verdict in zip(tools,expected):
        check(any("engine:l7-mcp" in x and "decision="+verdict+" " in x and "tools="+tool+" " in x for x in lines),f"Missing host evidence: {tool}")
    current=snapshot()
    save(stage+"-grafana.json",current)
    check(current==baseline,"Grafana changed")
    row={"stage":stage,"version":policy["active_version"],"hash":policy["hash"],"statuses":{t:events[t]["status"] for t in tools},"sandbox":identity()}
    print(json.dumps(row),flush=True)
    return row

ip=address("clawtrim-mcp")
graf=address("clawtrim-grafana")
tools=["search_dashboards","create_folder","get_dashboard_panel_queries"]
check("127.0.0.1:27670" in cmd("openshell","status"),"Wrong gateway")
bootstrap=cmd("node","lab/backend.mjs")
name=(lab/"name").read_text()
initial=identity()
check(initial["main_process_instance_id"],"No runtime identity")
control="ClawTrim-Control-"+run
check(control not in snapshot()["folders"],"Nonunique control")
ctl=parse(cmd("python3","lab/probe.py",ip,control))
save("host-control.json",ctl)
check(content(ctl[tools[1]])["title"]==control,"Write control failed")
baseline=snapshot()
save("baseline-grafana.json",baseline)
check(control in baseline["folders"],"Missing control folder")
broad, narrow = lab/"read.yaml", lab/"trimmed.yaml"
text=pathlib.Path("lab/base.yaml").read_text().replace("host: clawtrim-mcp","host: "+ip)
broad.write_text(text)
narrow.write_text("".join(line for line in text.splitlines(keepends=True) if "tool: get_dashboard_panel_queries" not in line))
for path in [broad,narrow]: (out/path.name).write_text(path.read_text())
rows=[]
try:
    rows.append(probe("read",False))
    rows.append(probe("trimmed",True))
    rows.append(probe("restored",False))
finally:
    if len(rows)!=3: apply(broad)
check(rows[0]["hash"]==rows[2]["hash"]!=rows[1]["hash"],"Restore hash mismatch")
save("summary.json",{"result":"GO","run":run,"gateway":cmd("openshell","status"),"openclaw":cmd("openclaw","--version"),
     "node":cmd("node","--version"),"grafana":grafana("health")["version"],"mcp":ctl["initialize"]["payload"]["result"]["serverInfo"],
     "backend":"OpenClaw SDK + @openclaw/openshell-sandbox, remote, no LLM","bootstrap":bootstrap,"host_control":control,
     "grafana_unchanged_after_control":True,"same_main_process":True,"runs":rows})
(out/"SHA256SUMS").write_text("".join(hashlib.sha256(f.read_bytes()).hexdigest()+"  "+f.name+"\n" for f in sorted(out.iterdir()) if f.is_file() and f.name!="SHA256SUMS"))
print("GO",out)
