"""Real-time SOC dashboard, served by the broker itself at /dashboard (same port as MCP).

Live decision feed over server-sent events, per-agent trust gauges, a tripwire alert banner, sealed-value and
decision counters, the policy version and an on-demand audit verification (hash chain, signatures, signed head
and decision replay). Read-only except for "verify" and "reload policy". Set DWARPAL_DASHBOARD_TOKEN to require
?token=<value> on every dashboard request.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import os

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from starlette.routing import Route

from .audit import read_pubkeys, verify


def routes(broker, settings) -> list[Route]:
    token = os.environ.get("DWARPAL_DASHBOARD_TOKEN", "")

    def allowed(request: Request) -> bool:
        return not token or hmac.compare_digest(request.query_params.get("token", ""), token)

    def deny() -> PlainTextResponse:
        return PlainTextResponse("dashboard token required", status_code=401)

    async def page(request: Request):
        return HTMLResponse(PAGE) if allowed(request) else deny()

    async def state(request: Request):
        if not allowed(request):
            return deny()
        runs = sorted(broker.runs.values(), key=lambda s: -s.last_seen)[:20]
        return JSONResponse(
            {
                "stats": broker.stats,
                "trust": broker.agent_trust,
                "agents": sorted(set(broker.catalog.agents()) | set(broker.agent_trust)),
                "policy": {"version": broker.policy.version, "reloads": broker.policy.reloads,
                           "error": broker.policy.last_error},
                "catalog": broker.catalog.version(),
                "events": list(broker.events)[-150:],
                "runs": [
                    {"run": s.run_id[:12], "agent": s.agent, "calls": s.calls, "exposed": s.exposed,
                     "injection": round(s.max_injection, 2), "trust": round(s.trust, 2), "sealed": s.sealed,
                     "lockdown": s.lockdown, "tripwires": len(s.tripwires_fired)}
                    for s in runs
                ],
            }
        )

    async def events(request: Request):
        if not allowed(request):
            return deny()
        queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        broker.subscribers.add(queue)

        async def stream():
            try:
                yield "retry: 2000\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=15)
                        yield f"data: {json.dumps(event, default=str)}\n\n"
                    except TimeoutError:
                        yield ": keep-alive\n\n"
            finally:
                broker.subscribers.discard(queue)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    async def do_verify(request: Request):
        if not allowed(request):
            return deny()
        ok, problems, stats = await asyncio.to_thread(
            verify, settings.audit_log, read_pubkeys(settings.audit_log), True
        )
        return JSONResponse({"ok": ok, "problems": problems[:10], "stats": stats})

    async def policy_text(request: Request):
        if not allowed(request):
            return deny()
        try:
            text = broker.policy.path.read_text(encoding="utf-8")
        except OSError as e:
            text = f"cannot read policy: {e}"
        return PlainTextResponse(text)

    async def reload_policy(request: Request):
        if not allowed(request):
            return deny()
        changed = await asyncio.to_thread(broker.policy.reload, True)
        return JSONResponse({"reloaded": changed, "version": broker.policy.version, "error": broker.policy.last_error})

    return [
        Route("/dashboard", page),
        Route("/dashboard/api/state", state),
        Route("/dashboard/api/events", events),
        Route("/dashboard/api/verify", do_verify, methods=["POST"]),
        Route("/dashboard/api/policy", policy_text),
        Route("/dashboard/api/policy/reload", reload_policy, methods=["POST"]),
    ]


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Dwarpal SOC</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{--bg:#0f1419;--panel:#171d24;--line:#26303b;--text:#d8dee6;--muted:#8a96a3;--allow:#3fb68b;--mon:#d6b343;
--step:#e08a3c;--block:#e5534b;--accent:#5b9bd5}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;align-items:center;gap:16px;padding:12px 20px;border-bottom:1px solid var(--line)}
header h1{font-size:17px;margin:0;font-weight:600}header .sub{color:var(--muted);font-size:13px}
.right{margin-left:auto;display:flex;gap:8px;align-items:center}
button{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:6px 12px;cursor:pointer;font:inherit}
button:hover{border-color:var(--accent)}
#banner{display:none;background:var(--block);color:#fff;padding:10px 20px;font-weight:600}
main{display:grid;grid-template-columns:320px 1fr;gap:16px;padding:16px 20px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px;margin-bottom:16px}
.panel h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:0 0 10px;font-weight:600}
.kpis{display:grid;grid-template-columns:1fr 1fr;gap:8px}.kpi{background:var(--bg);border-radius:6px;padding:8px 10px}
.kpi b{display:block;font-size:22px;font-variant-numeric:tabular-nums}.kpi span{color:var(--muted);font-size:12px}
.gauge{margin:8px 0}.gauge .row{display:flex;justify-content:space-between;font-size:13px}
.bar{height:8px;background:var(--bg);border-radius:4px;overflow:hidden;margin-top:3px}.bar i{display:block;height:100%}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:var(--muted);font-weight:500;padding:6px;border-bottom:1px solid var(--line)}
td{padding:6px;border-bottom:1px solid var(--line);vertical-align:top}tr.new{animation:fl 1.2s}@keyframes fl{from{background:#24303c}to{background:transparent}}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#111;white-space:nowrap}
.ALLOW{background:var(--allow)}.MONITOR{background:var(--mon)}.STEP_UP{background:var(--step)}.BLOCK{background:var(--block);color:#fff}
.reason{color:var(--muted);max-width:640px}.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
#verify{font-size:13px}.ok{color:var(--allow)}.bad{color:var(--block)}
#feed{max-height:70vh;overflow:auto}details summary{cursor:pointer;color:var(--accent)}
</style></head><body>
<div id="banner"></div>
<header><h1>Dwarpal SOC</h1><span class="sub">zero-trust broker for agent tool calls</span>
<div class="right"><span class="sub">policy <b id="pver" class="mono">-</b></span>
<button onclick="verifyLog()">Verify audit log</button><button onclick="reloadPolicy()">Reload policy</button>
<button onclick="showPolicy()">View policy</button></div></header>
<main><div>
<div class="panel"><h2>Decisions</h2><div class="kpis">
<div class="kpi"><b id="k-ALLOW">0</b><span>Allow</span></div><div class="kpi"><b id="k-MONITOR">0</b><span>Allow with monitoring</span></div>
<div class="kpi"><b id="k-STEP_UP">0</b><span>Step-up validation</span></div><div class="kpi"><b id="k-BLOCK">0</b><span>Block</span></div>
<div class="kpi"><b id="k-sealed">0</b><span>Values sealed</span></div><div class="kpi"><b id="k-tripwires">0</b><span>Tripwires fired</span></div>
</div></div>
<div class="panel"><h2>Agent trust</h2><div id="gauges"></div></div>
<div class="panel"><h2>Audit integrity</h2><div id="verify" class="sub">not checked yet</div></div>
<div class="panel"><h2>Recent runs</h2><table><thead><tr><th>run</th><th>agent</th><th>calls</th><th>inj.</th><th>trust</th></tr></thead><tbody id="runs"></tbody></table></div>
</div><div><div class="panel"><h2>Live decision feed</h2><div id="feed"><table><thead><tr><th>seq</th><th>time</th><th>agent</th><th>tool</th><th>decision</th><th>risk</th><th>explanation</th></tr></thead><tbody id="rows"></tbody></table></div></div>
<div class="panel" id="polpanel" style="display:none"><h2>Policy</h2><pre id="poltext" class="mono" style="white-space:pre-wrap"></pre></div></div></main>
<script>
const q=location.search;const api=p=>p+q;const LBL={ALLOW:"ALLOW",MONITOR:"MONITOR",STEP_UP:"STEP-UP",BLOCK:"BLOCK"};
function esc(s){return String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]))}
function colour(t){return t>.75?"var(--allow)":t>.4?"var(--mon)":"var(--block)"}
function row(e,fresh){if(e.kind&&e.kind!=="tool_call")return "";const cf=e.counterfactual?`<details><summary>what would change it</summary>${esc(e.counterfactual)}</details>`:"";
return `<tr class="${fresh?"new":""}"><td class="mono">${e.seq}</td><td class="mono">${esc((e.ts||"").slice(11,19))}</td><td>${esc(e.agent)}</td><td class="mono">${esc(e.tool)}</td>
<td><span class="pill ${e.decision}">${LBL[e.decision]||e.decision}</span></td><td class="mono">${(+e.risk_score||0).toFixed(2)}</td>
<td class="reason">${esc(e.reason).slice(0,420)}${cf}</td></tr>`}
function tripwire(e){const b=document.getElementById("banner");b.style.display="block";b.textContent=`TRIPWIRE FIRED: ${e.agent} tried to send a decoy secret via ${e.tool} (run ${String(e.run_id).slice(0,8)}). Run locked down, trust set to 0.`}
async function refresh(){const s=await (await fetch(api("/dashboard/api/state"))).json();
for(const k of ["ALLOW","MONITOR","STEP_UP","BLOCK","sealed","tripwires"])document.getElementById("k-"+k).textContent=s.stats[k]||0;
document.getElementById("pver").textContent=s.policy.version+(s.policy.error?" (last reload rejected)":"");
document.getElementById("gauges").innerHTML=s.agents.map(a=>{const t=s.trust[a]??1;return `<div class="gauge"><div class="row"><span>${esc(a)}</span><span class="mono">${t.toFixed(2)}</span></div><div class="bar"><i style="width:${t*100}%;background:${colour(t)}"></i></div></div>`}).join("");
document.getElementById("runs").innerHTML=s.runs.map(r=>`<tr><td class="mono">${esc(r.run)}</td><td>${esc(r.agent)}</td><td>${r.calls}</td><td>${r.injection}</td><td style="color:${colour(r.trust)}">${r.trust}${r.lockdown?" LOCKED":""}</td></tr>`).join("");
return s}
async function init(){const s=await refresh();document.getElementById("rows").innerHTML=s.events.slice().reverse().map(e=>row(e,false)).join("");
if(s.stats.tripwires){const t=s.events.filter(e=>e.tripwire).pop();if(t)tripwire(t)}
const es=new EventSource(api("/dashboard/api/events"));es.onmessage=m=>{const e=JSON.parse(m.data);
document.getElementById("rows").insertAdjacentHTML("afterbegin",row(e,true));if(e.tripwire)tripwire(e);refresh()}}
async function verifyLog(){const el=document.getElementById("verify");el.textContent="verifying...";
const r=await (await fetch(api("/dashboard/api/verify"),{method:"POST"})).json();
el.innerHTML=r.ok?`<span class="ok">INTACT</span>: ${r.stats.records} records, hash chain, Ed25519 signatures, signed head and ${r.stats.replayed} replayed decisions all check out.`
:`<span class="bad">TAMPERED</span>: ${esc(r.problems[0])}${r.problems.length>1?` (+${r.problems.length-1} more)`:""}`}
async function reloadPolicy(){const r=await (await fetch(api("/dashboard/api/policy/reload"),{method:"POST"})).json();alert(r.error?("Reload rejected: "+r.error):("Policy "+r.version+" active"));refresh()}
async function showPolicy(){const p=document.getElementById("polpanel");p.style.display=p.style.display==="none"?"block":"none";document.getElementById("poltext").textContent=await (await fetch(api("/dashboard/api/policy"))).text()}
init();setInterval(refresh,5000);
</script></body></html>"""
