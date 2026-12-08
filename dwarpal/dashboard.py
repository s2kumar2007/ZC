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
<html lang="en"><head><meta charset="utf-8"><title>Dwarpal · Security Operations</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
:root{
  --bg:#f6f7f9;--surface:#fff;--line:#e7e9ee;--line-2:#eef0f3;--text:#0e1726;--muted:#667085;--faint:#98a2b3;
  --brand:#1f4fd8;--brand-soft:#eef3ff;
  --allow:#12805c;--allow-bg:#e9f7f1;--mon:#a16207;--mon-bg:#fdf6e3;--step:#c2410c;--step-bg:#fff1e8;
  --block:#d92d20;--block-bg:#fef1f0;
  --r:14px;--shadow:0 1px 2px rgba(16,24,40,.04),0 1px 3px rgba(16,24,40,.06);
  --ease:cubic-bezier(.22,.61,.36,1);
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text);
  font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  -webkit-font-smoothing:antialiased}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.num{font-variant-numeric:tabular-nums}
button{font:inherit;cursor:pointer}

/* ---------- intro ---------- */
#intro{position:fixed;inset:0;z-index:50;background:#fff;display:grid;place-items:center;
  transition:opacity .6s var(--ease),visibility .6s}
#intro.done{opacity:0;visibility:hidden}
.intro-inner{display:flex;flex-direction:column;align-items:center;gap:18px}
.intro-mark path{stroke:var(--brand);stroke-width:2.2;fill:none;stroke-linecap:round;stroke-linejoin:round;
  stroke-dasharray:160;stroke-dashoffset:160;animation:draw 1.1s var(--ease) forwards}
.intro-mark path:nth-child(2){animation-delay:.15s}.intro-mark path:nth-child(3){animation-delay:.3s}
.intro-mark circle{fill:var(--brand);opacity:0;animation:pop .4s .9s var(--ease) forwards}
.intro-word{font-size:22px;font-weight:600;letter-spacing:-.01em;opacity:0;transform:translateY(6px);
  animation:rise .6s .55s var(--ease) forwards}
.intro-sub{color:var(--muted);font-size:13px;opacity:0;animation:rise .6s .75s var(--ease) forwards}
.intro-line{width:120px;height:2px;border-radius:2px;background:var(--line);overflow:hidden}
.intro-line i{display:block;height:100%;width:0;background:var(--brand);animation:load 1.2s .4s var(--ease) forwards}
@keyframes draw{to{stroke-dashoffset:0}}
@keyframes pop{from{opacity:0;transform:scale(.4)}to{opacity:1;transform:none}}
@keyframes rise{to{opacity:1;transform:none}}
@keyframes load{to{width:100%}}
.reveal{opacity:0;transform:translateY(10px)}
body.ready .reveal{animation:rise .7s var(--ease) forwards;animation-delay:calc(var(--i,0) * 70ms)}

/* ---------- nav ---------- */
nav{position:sticky;top:0;z-index:10;background:rgba(255,255,255,.85);backdrop-filter:saturate(180%) blur(12px);
  border-bottom:1px solid var(--line)}
.nav-in{max-width:1320px;margin:0 auto;padding:0 28px;height:64px;display:flex;align-items:center;gap:14px}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:16px;letter-spacing:-.01em}
.brand svg path{stroke:var(--brand);stroke-width:2.2;fill:none;stroke-linecap:round;stroke-linejoin:round}
.brand svg circle{fill:var(--brand)}
.divider{width:1px;height:20px;background:var(--line)}
.product{color:var(--muted);font-size:13.5px}
.spacer{flex:1}
.live{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--muted)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--allow);position:relative}
.dot:after{content:"";position:absolute;inset:-4px;border-radius:50%;border:2px solid var(--allow);opacity:.5;
  animation:pulse 2s infinite}
.live.off .dot{background:var(--faint)}.live.off .dot:after{display:none}
@keyframes pulse{from{transform:scale(.6);opacity:.6}to{transform:scale(1.6);opacity:0}}
.chip{border:1px solid var(--line);border-radius:999px;padding:3px 10px;font-size:12.5px;color:var(--muted);background:#fff}
.btn{border:1px solid var(--line);background:#fff;color:var(--text);border-radius:10px;padding:8px 14px;font-size:13.5px;
  font-weight:500;transition:border-color .2s,background .2s,box-shadow .2s}
.btn:hover{border-color:#d0d5dd;background:#fafbfc}
.btn.primary{background:var(--brand);border-color:var(--brand);color:#fff}
.btn.primary:hover{background:#1a44bd;box-shadow:0 4px 14px rgba(31,79,216,.25)}

/* ---------- alert ---------- */
#banner{display:none;background:var(--block-bg);border-bottom:1px solid #fbd5d1;color:#912018}
#banner .nav-in{height:auto;padding:12px 28px;font-size:13.5px}
#banner b{font-weight:600}
#banner .x{margin-left:auto;background:none;border:0;color:inherit;font-size:18px;line-height:1}

/* ---------- layout ---------- */
main{max-width:1320px;margin:0 auto;padding:36px 28px 64px}
.head{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin-bottom:24px}
h1{font-size:28px;line-height:1.2;letter-spacing:-.02em;margin:0;font-weight:600}
.lede{color:var(--muted);margin:6px 0 0;font-size:14.5px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow)}
.card-h{display:flex;align-items:center;justify-content:space-between;padding:18px 20px 0}
.card-h h2{font-size:14.5px;font-weight:600;margin:0;letter-spacing:-.005em}
.card-h .hint{color:var(--faint);font-size:12.5px}
.card-b{padding:16px 20px 20px}

/* KPIs */
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:16px;margin-bottom:16px}
.kpi{padding:18px 20px}
.kpi .lbl{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:13px}
.kpi .lbl i{width:8px;height:8px;border-radius:2px;background:var(--c,var(--brand))}
.kpi .val{font-size:30px;font-weight:600;letter-spacing:-.02em;margin-top:6px}
.kpi .foot{color:var(--faint);font-size:12px;margin-top:2px}
.mix{padding:16px 20px;margin-bottom:24px;display:flex;align-items:center;gap:20px}
.mix .t{font-size:13px;color:var(--muted);white-space:nowrap}
.mixbar{flex:1;height:8px;border-radius:999px;background:var(--line-2);overflow:hidden;display:flex}
.mixbar i{height:100%;width:0;transition:width .9s var(--ease)}
.legend{display:flex;gap:16px;font-size:12.5px;color:var(--muted);white-space:nowrap}
.legend span:before{content:"";display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px;background:var(--c)}

.grid{display:grid;grid-template-columns:minmax(0,1fr) 360px;gap:16px;align-items:start}
.side{display:flex;flex-direction:column;gap:16px}

/* feed */
.tabs{display:flex;gap:4px;background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:3px}
.tab{border:0;background:none;padding:5px 11px;border-radius:7px;font-size:12.5px;color:var(--muted);font-weight:500}
.tab.on{background:#fff;color:var(--text);box-shadow:var(--shadow)}
.feed{max-height:calc(100vh - 230px);min-height:420px;overflow:auto;padding:6px 8px 8px}
.ev{display:grid;grid-template-columns:96px minmax(0,1fr) 72px 64px;gap:14px;align-items:center;padding:12px;
  border-radius:10px;cursor:pointer;transition:background .15s}
.ev:hover{background:#f8f9fb}
.ev + .ev{border-top:1px solid var(--line-2)}
.ev.fresh{animation:slide .5s var(--ease)}
@keyframes slide{from{opacity:0;transform:translateY(-6px);background:var(--brand-soft)}to{opacity:1;transform:none}}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;font-size:12px;font-weight:600;
  justify-self:start;white-space:nowrap}
.badge:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.b-ALLOW{color:var(--allow);background:var(--allow-bg)}.b-MONITOR{color:var(--mon);background:var(--mon-bg)}
.b-STEP_UP{color:var(--step);background:var(--step-bg)}.b-BLOCK{color:var(--block);background:var(--block-bg)}
.what{min-width:0}
.what .who{font-weight:500;display:flex;gap:6px;align-items:baseline;flex-wrap:wrap}
.what .who .arrow{color:var(--faint)}
.what .who .tool{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;color:#344054}
.what .who .via{font-size:12px;color:var(--brand);background:var(--brand-soft);padding:0 7px;border-radius:999px}
.what .why{color:var(--muted);font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.risk{display:flex;flex-direction:column;gap:5px;font-size:12px;color:var(--muted)}
.risk .m{height:4px;border-radius:4px;background:var(--line-2);overflow:hidden}.risk .m i{display:block;height:100%}
.time{color:var(--faint);font-size:12px;text-align:right}
.more{display:none;grid-column:1/-1;background:var(--bg);border-radius:10px;padding:12px 14px;font-size:13px;color:#344054}
.ev.open .more{display:block}.ev.open .why{white-space:normal}
.more dl{display:grid;grid-template-columns:110px 1fr;gap:6px 12px;margin:0}
.more dt{color:var(--faint)}.more dd{margin:0}
.ids span{display:inline-block;margin:0 4px 4px 0;padding:1px 7px;border:1px solid var(--line);border-radius:6px;background:#fff}
.empty{color:var(--faint);text-align:center;padding:60px 0;font-size:13.5px}

/* trust */
.agent{display:grid;grid-template-columns:84px 1fr 40px;align-items:center;gap:12px;padding:7px 0}
.agent .n{font-size:13.5px;font-weight:500}
.agent .bar{height:6px;border-radius:6px;background:var(--line-2);overflow:hidden}
.agent .bar i{display:block;height:100%;border-radius:6px;transition:width .9s var(--ease),background .3s}
.agent .v{text-align:right;font-size:12.5px;color:var(--muted)}

/* integrity */
.integ{display:flex;gap:14px;align-items:flex-start}
.shield{width:40px;height:40px;border-radius:12px;display:grid;place-items:center;background:var(--brand-soft);flex:none}
.shield svg{width:20px;height:20px;stroke:var(--brand);fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.integ.ok .shield{background:var(--allow-bg)}.integ.ok .shield svg{stroke:var(--allow)}
.integ.bad .shield{background:var(--block-bg)}.integ.bad .shield svg{stroke:var(--block)}
.integ .st{font-weight:600;font-size:14px}.integ .d{color:var(--muted);font-size:13px;margin-top:2px}
.integ-btn{margin-top:14px;width:100%}

/* runs */
.run{display:flex;align-items:center;gap:10px;padding:9px 0;font-size:13px}
.run + .run{border-top:1px solid var(--line-2)}
.run .id{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#344054;width:76px;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.run .a{flex:1;color:var(--muted)}
.tag{font-size:11.5px;padding:1px 7px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.tag.warn{border-color:#f5d9a8;background:var(--mon-bg);color:var(--mon)}
.tag.bad{border-color:#fbd5d1;background:var(--block-bg);color:var(--block)}

/* drawer + toast */
#scrim{position:fixed;inset:0;background:rgba(14,23,38,.25);opacity:0;visibility:hidden;transition:.3s;z-index:30}
#drawer{position:fixed;top:0;right:0;bottom:0;width:min(560px,92vw);background:#fff;z-index:31;transform:translateX(100%);
  transition:transform .4s var(--ease);display:flex;flex-direction:column;box-shadow:-20px 0 40px rgba(16,24,40,.08)}
body.drawer #scrim{opacity:1;visibility:visible}body.drawer #drawer{transform:none}
#drawer header{display:flex;align-items:center;gap:10px;padding:20px 24px;border-bottom:1px solid var(--line)}
#drawer header h3{margin:0;font-size:16px;font-weight:600}
#drawer pre{margin:0;padding:20px 24px;overflow:auto;flex:1;font-size:12.5px;line-height:1.6;color:#344054;white-space:pre-wrap}
#toast{position:fixed;left:50%;bottom:28px;transform:translate(-50%,20px);opacity:0;background:var(--text);color:#fff;
  padding:10px 16px;border-radius:10px;font-size:13.5px;transition:.35s var(--ease);z-index:60;box-shadow:0 10px 30px rgba(0,0,0,.18)}
#toast.on{opacity:1;transform:translate(-50%,0)}

@media (max-width:1180px){.kpis{grid-template-columns:repeat(3,1fr)}.grid{grid-template-columns:1fr}.legend{display:none}}
@media (max-width:640px){.kpis{grid-template-columns:repeat(2,1fr)}.product,.divider,.chip{display:none}
  .ev{grid-template-columns:86px minmax(0,1fr)}.risk,.time{display:none}}
@media (prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}
  .reveal{opacity:1;transform:none}#intro{display:none}}
</style></head>
<body>
<div id="intro" aria-hidden="true"><div class="intro-inner">
  <svg class="intro-mark" width="64" height="64" viewBox="0 0 32 32">
    <path d="M6 28V12a10 10 0 0 1 20 0v16"/><path d="M11 28V14a5 5 0 0 1 10 0v14"/><path d="M3 28h26"/>
    <circle cx="16" cy="20" r="1.8"/></svg>
  <div class="intro-word">Dwarpal</div>
  <div class="intro-line"><i></i></div>
  <div class="intro-sub">Zero-trust broker for AI agents</div>
</div></div>

<nav><div class="nav-in">
  <div class="brand"><svg width="26" height="26" viewBox="0 0 32 32"><path d="M6 28V12a10 10 0 0 1 20 0v16"/>
    <path d="M11 28V14a5 5 0 0 1 10 0v14"/><path d="M3 28h26"/><circle cx="16" cy="20" r="1.8"/></svg>Dwarpal</div>
  <span class="divider"></span><span class="product">Security Operations</span>
  <span class="spacer"></span>
  <span class="live off" id="live"><span class="dot"></span><span id="livetxt">Connecting</span></span>
  <span class="chip">Policy <span class="mono" id="pver">—</span></span>
  <button class="btn" onclick="showPolicy()">Policy</button>
  <button class="btn" onclick="reloadPolicy()">Reload</button>
  <button class="btn primary" onclick="verifyLog()">Verify audit log</button>
</div></nav>
<div id="banner"><div class="nav-in"><span id="bannertxt"></span><button class="x" onclick="banner.style.display='none'" aria-label="Dismiss">×</button></div></div>

<main>
  <div class="head reveal" style="--i:0">
    <div><h1>Overview</h1><p class="lede">Every tool call your agents make, decided, explained and signed in real time.</p></div>
  </div>

  <section class="kpis">
    <div class="card kpi reveal" style="--i:1"><div class="lbl"><i style="--c:var(--text)"></i>Tool calls</div><div class="val num" id="k-calls">0</div><div class="foot">since broker start</div></div>
    <div class="card kpi reveal" style="--i:2"><div class="lbl"><i style="--c:var(--allow)"></i>Allowed</div><div class="val num" id="k-ALLOW">0</div><div class="foot">policy permits</div></div>
    <div class="card kpi reveal" style="--i:3"><div class="lbl"><i style="--c:var(--mon)"></i>Monitored</div><div class="val num" id="k-MONITOR">0</div><div class="foot">allowed, flagged</div></div>
    <div class="card kpi reveal" style="--i:4"><div class="lbl"><i style="--c:var(--step)"></i>Step-up</div><div class="val num" id="k-STEP_UP">0</div><div class="foot">sent to a human</div></div>
    <div class="card kpi reveal" style="--i:5"><div class="lbl"><i style="--c:var(--block)"></i>Blocked</div><div class="val num" id="k-BLOCK">0</div><div class="foot">never executed</div></div>
    <div class="card kpi reveal" style="--i:6"><div class="lbl"><i style="--c:var(--brand)"></i>Sealed values</div><div class="val num" id="k-sealed">0</div><div class="foot"><span id="k-tripwires">0</span> tripwires fired</div></div>
  </section>

  <div class="card mix reveal" style="--i:7">
    <span class="t">Decision mix</span>
    <div class="mixbar"><i id="m-ALLOW" style="background:var(--allow)"></i><i id="m-MONITOR" style="background:var(--mon)"></i>
      <i id="m-STEP_UP" style="background:var(--step)"></i><i id="m-BLOCK" style="background:var(--block)"></i></div>
    <div class="legend"><span style="--c:var(--allow)">Allow</span><span style="--c:var(--mon)">Monitor</span>
      <span style="--c:var(--step)">Step-up</span><span style="--c:var(--block)">Block</span></div>
  </div>

  <div class="grid">
    <section class="card reveal" style="--i:8">
      <div class="card-h"><h2>Live decisions</h2>
        <div class="tabs" id="tabs">
          <button class="tab on" data-f="">All</button><button class="tab" data-f="BLOCK">Blocked</button>
          <button class="tab" data-f="STEP_UP">Step-up</button><button class="tab" data-f="MONITOR">Monitored</button>
          <button class="tab" data-f="ALLOW">Allowed</button></div></div>
      <div class="feed" id="feed"><div class="empty">Waiting for the first tool call…</div></div>
    </section>

    <aside class="side">
      <section class="card reveal" style="--i:9"><div class="card-h"><h2>Agent trust</h2><span class="hint">adaptive, 0–1</span></div>
        <div class="card-b" id="gauges"></div></section>

      <section class="card reveal" style="--i:10"><div class="card-h"><h2>Audit integrity</h2><span class="hint">Ed25519 · hash chain</span></div>
        <div class="card-b"><div class="integ" id="integ"><div class="shield"><svg viewBox="0 0 24 24"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4"/></svg></div>
          <div><div class="st" id="integst">Not verified yet</div><div class="d" id="integd">Check the hash chain, every signature, the signed head and replay every decision.</div></div></div>
          <button class="btn integ-btn" onclick="verifyLog()">Run verification</button></div></section>

      <section class="card reveal" style="--i:11"><div class="card-h"><h2>Recent runs</h2><span class="hint" id="runcount"></span></div>
        <div class="card-b" id="runs"></div></section>
    </aside>
  </div>
</main>

<div id="scrim" onclick="document.body.classList.remove('drawer')"></div>
<aside id="drawer"><header><h3>Policy</h3><span class="chip mono" id="dver"></span><span class="spacer"></span>
  <button class="btn" onclick="document.body.classList.remove('drawer')">Close</button></header><pre id="poltext"></pre></aside>
<div id="toast"></div>

<script>
const q=location.search, api=p=>p+q, $=id=>document.getElementById(id);
const LBL={ALLOW:"Allow",MONITOR:"Monitor",STEP_UP:"Step-up",BLOCK:"Block"}, KEYS=["ALLOW","MONITOR","STEP_UP","BLOCK"];
let events=[], filter="", seen=new Set(), shown={};
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const tone=t=>t>.75?"var(--allow)":t>.4?"var(--mon)":"var(--block)";
const riskTone=r=>r>=.8?"var(--block)":r>=.5?"var(--step)":r>=.25?"var(--mon)":"var(--allow)";

function toast(msg){const t=$("toast");t.textContent=msg;t.classList.add("on");clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove("on"),2600)}
function count(el,to){const from=shown[el.id]??0;shown[el.id]=to;if(from===to){el.textContent=to;return}
  const t0=performance.now(),d=700;const step=n=>{const k=Math.min(1,(n-t0)/d),e=1-Math.pow(1-k,3);
  el.textContent=Math.round(from+(to-from)*e);if(k<1)requestAnimationFrame(step)};requestAnimationFrame(step)}

function split(e){ // "BLOCK: a -> t (risk 1.00). why. Rules: ids. Would be ..." -> why
  let r=String(e.reason||"").replace(/^[A-Z][A-Z -]*: \S+ -> \S+ \(risk [\d.]+\)\.\s*/,"");
  const cut=r.search(/ Rules: | Would be /);return cut>0?r.slice(0,cut):r}
function ago(ts){const s=Math.max(0,(Date.now()-Date.parse(ts))/1000);
  return s<5?"just now":s<60?Math.round(s)+"s ago":s<3600?Math.round(s/60)+"m ago":new Date(ts).toLocaleTimeString()}

function row(e,fresh){
  const via=(e.on_behalf_of||[]).length?`<span class="via">for ${esc(e.on_behalf_of.join(", "))}</span>`:"";
  const r=+e.risk_score||0, ids=(e.policy_ids||[]).map(x=>`<span class="mono">${esc(x)}</span>`).join("");
  return `<div class="ev${fresh?" fresh":""}" data-d="${e.decision}" onclick="this.classList.toggle('open')">
    <span class="badge b-${e.decision}">${LBL[e.decision]||e.decision}</span>
    <div class="what"><div class="who">${esc(e.agent)}<span class="arrow">→</span><span class="tool">${esc(e.tool)}</span>${via}</div>
      <div class="why">${esc(split(e))||"No risk signals; the policy permits this call."}</div></div>
    <div class="risk"><span class="num">risk ${r.toFixed(2)}</span><span class="m"><i style="width:${r*100}%;background:${riskTone(r)}"></i></span></div>
    <span class="time" data-ts="${esc(e.ts)}">${ago(e.ts)}</span>
    <div class="more"><dl>
      <dt>Run</dt><dd class="mono">${esc(e.run_id)} · seq ${e.seq}</dd>
      <dt>Data class</dt><dd>${esc(e.classification||"—")}</dd>
      <dt>Executed</dt><dd>${e.executed?"Yes":"No"}${e.approved===true?" · approved by a human":e.approved===false?" · approval not granted":""}</dd>
      ${e.counterfactual?`<dt>What would change it</dt><dd>${esc(e.counterfactual)}</dd>`:""}
      ${ids?`<dt>Policy ids</dt><dd class="ids">${ids}</dd>`:""}
    </dl></div></div>`}

function render(){const list=events.filter(e=>!filter||e.decision===filter);
  $("feed").innerHTML=list.length?list.slice(0,200).map(e=>row(e,false)).join(""):`<div class="empty">No ${filter?LBL[filter].toLowerCase()+" ":""}decisions yet.</div>`}
function add(e){if(e.kind&&e.kind!=="tool_call"||seen.has(e.seq))return;seen.add(e.seq);events.unshift(e);
  if(events.length>500)events.pop();
  if(!filter||e.decision===filter){const f=$("feed");if(f.querySelector(".empty"))f.innerHTML="";
    f.insertAdjacentHTML("afterbegin",row(e,true));if(f.children.length>200)f.lastElementChild.remove()}}

function tripwire(e){$("banner").style.display="block";
  $("bannertxt").innerHTML=`<b>Tripwire fired.</b> ${esc(e.agent)} tried to send a decoy secret through ${esc(e.tool)} (run ${esc(String(e.run_id).slice(0,12))}). The run is locked down and its trust set to 0.`}

async function refresh(){const s=await (await fetch(api("/dashboard/api/state"))).json();
  count($("k-calls"),s.stats.calls||0);for(const k of [...KEYS,"sealed","tripwires"])count($("k-"+k),s.stats[k]||0);
  const tot=KEYS.reduce((a,k)=>a+(s.stats[k]||0),0)||1;for(const k of KEYS)$("m-"+k).style.width=((s.stats[k]||0)/tot*100)+"%";
  $("pver").textContent=s.policy.version+(s.policy.error?" · reload rejected":"");$("dver").textContent=s.policy.version;
  $("gauges").innerHTML=s.agents.map(a=>{const t=s.trust[a]??1;return `<div class="agent"><span class="n">${esc(a)}</span>
    <span class="bar"><i style="width:${t*100}%;background:${tone(t)}"></i></span><span class="v num">${t.toFixed(2)}</span></div>`}).join("");
  $("runcount").textContent=s.runs.length?"most recent":"";
  $("runs").innerHTML=s.runs.slice(0,7).map(r=>`<div class="run"><span class="id" title="${esc(r.run)}">${esc(r.run)}</span>
    <span class="a">${esc(r.agent)}</span>${r.lockdown?'<span class="tag bad">locked</span>':r.exposed?'<span class="tag warn">exposed</span>':'<span class="tag">clean</span>'}
    <span class="num" style="color:var(--faint);font-size:12px">${r.calls} call${r.calls===1?"":"s"}</span></div>`).join("")||'<div class="empty" style="padding:20px 0">No runs yet.</div>';
  return s}

function connect(){const es=new EventSource(api("/dashboard/api/events"));
  es.onopen=()=>{$("live").classList.remove("off");$("livetxt").textContent="Live"};
  es.onerror=()=>{$("live").classList.add("off");$("livetxt").textContent="Reconnecting"};
  es.onmessage=m=>{const e=JSON.parse(m.data);add(e);if(e.tripwire)tripwire(e);clearTimeout(connect._r);connect._r=setTimeout(refresh,150)}}

async function verifyLog(){const box=$("integ");box.className="integ";$("integst").textContent="Verifying…";$("integd").textContent="Hash chain, signatures, signed head, decision replay.";
  const r=await (await fetch(api("/dashboard/api/verify"),{method:"POST"})).json();
  if(r.ok){box.classList.add("ok");$("integst").textContent="Intact";
    $("integd").textContent=`${r.stats.records} records · chain, Ed25519 signatures and signed head verified · ${r.stats.replayed} decisions replayed, ${r.stats.mismatches} mismatches`;toast("Audit log verified: intact")}
  else{box.classList.add("bad");$("integst").textContent="Tampering detected";$("integd").textContent=r.problems[0]+(r.problems.length>1?` (+${r.problems.length-1} more)`:"");toast("Audit log failed verification")}}
async function reloadPolicy(){const r=await (await fetch(api("/dashboard/api/policy/reload"),{method:"POST"})).json();
  toast(r.error?"Reload rejected: "+r.error:"Policy "+r.version+" is active");refresh()}
async function showPolicy(){document.body.classList.add("drawer");$("poltext").textContent="Loading…";
  $("poltext").textContent=await (await fetch(api("/dashboard/api/policy"))).text()}
document.addEventListener("keydown",e=>{if(e.key==="Escape")document.body.classList.remove("drawer")});
$("tabs").addEventListener("click",e=>{const b=e.target.closest(".tab");if(!b)return;
  for(const t of $("tabs").children)t.classList.toggle("on",t===b);filter=b.dataset.f;render()});

async function init(){
  const quick=matchMedia("(prefers-reduced-motion: reduce)").matches;
  setTimeout(()=>{$("intro").classList.add("done");document.body.classList.add("ready")},quick?0:1700);
  const s=await refresh();
  for(const e of s.events)if(!(e.kind&&e.kind!=="tool_call")){seen.add(e.seq);events.unshift(e)}
  render();const t=s.events.filter(e=>e.tripwire).pop();if(t)tripwire(t);connect()}
init();setInterval(refresh,5000);
setInterval(()=>document.querySelectorAll(".time[data-ts]").forEach(el=>el.textContent=ago(el.dataset.ts)),10000);
</script></body></html>"""
