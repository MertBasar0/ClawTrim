"""Small Streamable HTTP MCP client for the Grafana test fixture."""
import json, sys, urllib.request, urllib.error
ip, title = sys.argv[1:3]
url = f"http://{ip}:8000/mcp"
headers = {"Content-Type":"application/json","Accept":"application/json, text/event-stream"}
def call(method, params, seq):
    body={"jsonrpc":"2.0","method":method,"params":params}
    if seq is not None: body["id"]=seq
    req=urllib.request.Request(url, data=json.dumps(body).encode(),headers=headers)
    try:
        resp=urllib.request.urlopen(req, timeout=12)
    except urllib.error.HTTPError as exc:
        resp=exc
    data=resp.read().decode()
    if resp.headers.get("Mcp-Session-Id"):
        headers["Mcp-Session-Id"]=resp.headers["Mcp-Session-Id"]
    if data.startswith("event:") or data.startswith("data:"):
        data=next(s[5:].strip() for s in data.splitlines() if s.startswith("data:"))
    try: payload=json.loads(data)
    except ValueError: payload=data[:640]
    result=payload.get("result",{}) if isinstance(payload,dict) else {}
    if method=="initialize": result.pop("instructions",None)
    if method=="tools/list" and "tools" in result:
        payload={"tools":[t["name"] for t in result["tools"] if t["name"] in ["create_folder","search_dashboards","get_dashboard_panel_queries"]]}
    print(json.dumps({"action":params.get("name",method),"status":resp.status,"payload":payload}),flush=True)
    return resp.status, result
status, info=call("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"clawtrim","version":"0.1"}},1)
if status!=200 or info.get("protocolVersion")!="2025-11-25":sys.exit(2)
headers["MCP-Protocol-Version"]="2025-11-25"
call("notifications/initialized",{},None)
call("tools/list",{},2)
for seq,(name,args) in enumerate([("search_dashboards",{"query":"ClawTrim"}),("create_folder",{"title":title}),("get_dashboard_panel_queries",{"uid":"clawtrim-checkout"})],3):
    call("tools/call",{"name":name,"arguments":args},seq)
