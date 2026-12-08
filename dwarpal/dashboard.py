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
import shutil
import tempfile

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

    def verify_snapshot() -> tuple[bool, list, dict]:
        """Verify a consistent copy: the log and its signed head are taken together under the writer's lock, so a
        record being appended mid-check never reads as a truncated or tampered log."""
        log = broker.audit
        with tempfile.TemporaryDirectory(prefix="dwarpal-verify-") as tmp:
            copy = os.path.join(tmp, "audit.jsonl")
            with log._lock:
                shutil.copyfile(log.path, copy)
                for side in (".head", ".pub"):
                    if os.path.exists(str(log.path) + side):
                        shutil.copyfile(str(log.path) + side, copy + side)
            return verify(copy, read_pubkeys(copy), True)

    async def do_verify(request: Request):
        if not allowed(request):
            return deny()
        ok, problems, stats = await asyncio.to_thread(verify_snapshot)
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
  --bg:#f5f6f8;--surface:#fff;--surface-2:#fafbfc;--line:#e6e8ec;--line-2:#eef0f3;--text:#0e1726;--text-2:#344054;
  --muted:#667085;--faint:#98a2b3;--brand:#1f4fd8;--brand-2:#5b7cf0;--brand-soft:#eef3ff;
  --allow:#12805c;--allow-bg:#e8f6f0;--mon:#b7791f;--mon-bg:#fdf5e3;--step:#d4561c;--step-bg:#fff0e7;
  --block:#d92d20;--block-bg:#fef0ef;--flow:#c9d3ea;
  --r:14px;--shadow:0 1px 2px rgba(16,24,40,.04),0 1px 3px rgba(16,24,40,.06);--ease:cubic-bezier(.22,.61,.36,1);
  color-scheme:light;
}
html[data-theme=dark]{
  --bg:#0b0f17;--surface:#111723;--surface-2:#151c2a;--line:#1f2837;--line-2:#1a2230;--text:#e7ecf4;--text-2:#c4cddb;
  --muted:#8b97a9;--faint:#5f6b7d;--brand:#6d8dff;--brand-2:#8fa8ff;--brand-soft:#18233d;
  --allow:#34c08b;--allow-bg:#0f2a21;--mon:#e0b04a;--mon-bg:#2a2210;--step:#f08a4b;--step-bg:#2d1a10;
  --block:#ff6b5e;--block-bg:#321514;--flow:#2a3754;--shadow:0 1px 2px rgba(0,0,0,.3);color-scheme:dark;
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text);transition:background .3s,color .3s;
  font:14px/1.5 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  -webkit-font-smoothing:antialiased}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.num{font-variant-numeric:tabular-nums}
button{font:inherit;cursor:pointer;color:inherit}
svg text{font-family:inherit}

/* intro */
#intro{position:fixed;inset:0;z-index:80;background:var(--surface);display:grid;place-items:center;
  transition:opacity .6s var(--ease),visibility .6s}
#intro.done{opacity:0;visibility:hidden}
.intro-inner{display:flex;flex-direction:column;align-items:center;gap:18px}
.gate path{stroke:var(--brand);stroke-width:2.2;fill:none;stroke-linecap:round;stroke-linejoin:round}
.gate circle{fill:var(--brand)}
#intro .gate path{stroke-dasharray:160;stroke-dashoffset:160;animation:draw 1.1s var(--ease) forwards}
#intro .gate path:nth-child(2){animation-delay:.15s}#intro .gate path:nth-child(3){animation-delay:.3s}
#intro .gate circle{opacity:0;animation:pop .4s .9s var(--ease) forwards}
.intro-word{font-size:22px;font-weight:600;letter-spacing:-.01em;opacity:0;transform:translateY(6px);animation:rise .6s .55s var(--ease) forwards}
.intro-sub{color:var(--muted);font-size:13px;opacity:0;animation:rise .6s .75s var(--ease) forwards}
.intro-line{width:120px;height:2px;border-radius:2px;background:var(--line);overflow:hidden}
.intro-line i{display:block;height:100%;width:0;background:var(--brand);animation:load 1.2s .4s var(--ease) forwards}
@keyframes draw{to{stroke-dashoffset:0}}@keyframes pop{from{opacity:0;transform:scale(.4)}to{opacity:1;transform:none}}
@keyframes rise{to{opacity:1;transform:none}}@keyframes load{to{width:100%}}
.reveal{opacity:0;transform:translateY(10px)}
body.ready .reveal{animation:rise .7s var(--ease) forwards;animation-delay:calc(var(--i,0) * 60ms)}

/* nav */
nav{position:sticky;top:0;z-index:20;background:color-mix(in srgb,var(--surface) 86%,transparent);
  backdrop-filter:saturate(180%) blur(12px);border-bottom:1px solid var(--line)}
.nav-in{max-width:1400px;margin:0 auto;padding:0 28px;height:64px;display:flex;align-items:center;gap:14px}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:16px;letter-spacing:-.01em}
.divider{width:1px;height:20px;background:var(--line)}
.product{color:var(--muted);font-size:13.5px}
.spacer{flex:1}
.pill{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--line);border-radius:999px;padding:4px 11px;
  font-size:12.5px;color:var(--muted);background:var(--surface);white-space:nowrap}
.dot{width:8px;height:8px;border-radius:50%;background:var(--allow);position:relative;flex:none}
.dot.live:after{content:"";position:absolute;inset:-4px;border-radius:50%;border:2px solid var(--allow);opacity:.5;animation:pulse 2s infinite}
.dot.off{background:var(--faint)}.dot.bad{background:var(--block)}.dot.wait{background:var(--mon)}
@keyframes pulse{from{transform:scale(.6);opacity:.6}to{transform:scale(1.6);opacity:0}}
.btn{border:1px solid var(--line);background:var(--surface);border-radius:10px;padding:8px 14px;font-size:13.5px;font-weight:500;
  transition:border-color .2s,background .2s,box-shadow .2s}
.btn:hover{border-color:color-mix(in srgb,var(--text) 18%,var(--line));background:var(--surface-2)}
.btn.primary{background:var(--brand);border-color:var(--brand);color:#fff}
.btn.primary:hover{filter:brightness(1.08);box-shadow:0 4px 14px color-mix(in srgb,var(--brand) 30%,transparent)}
.icon{width:36px;height:36px;padding:0;display:grid;place-items:center}
.icon svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}

#banner{display:none;background:var(--block-bg);border-bottom:1px solid color-mix(in srgb,var(--block) 25%,transparent);color:var(--block)}
#banner .nav-in{height:auto;padding:11px 28px;font-size:13.5px}
#banner .x{margin-left:auto;background:none;border:0;font-size:18px;line-height:1}

/* layout */
main{max-width:1400px;margin:0 auto;padding:32px 28px 64px}
.head{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin-bottom:22px}
h1{font-size:28px;line-height:1.2;letter-spacing:-.02em;margin:0;font-weight:600}
.lede{color:var(--muted);margin:6px 0 0;font-size:14.5px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);min-width:0}
.card-h{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:18px 20px 0}
.card-h h2{font-size:14.5px;font-weight:600;margin:0}
.hint{color:var(--faint);font-size:12.5px}
.card-b{padding:14px 20px 20px}
.row{display:grid;gap:16px;margin-bottom:16px}
.r-kpi{grid-template-columns:repeat(6,minmax(0,1fr))}
.r-2{grid-template-columns:minmax(0,7fr) minmax(0,5fr)}
.r-main{grid-template-columns:minmax(0,1fr) 370px;align-items:start}
.side{display:flex;flex-direction:column;gap:16px}

/* kpi */
.kpi{padding:18px 20px;position:relative;overflow:hidden}
.kpi .lbl{display:flex;align-items:center;gap:8px;color:var(--muted);font-size:13px}
.kpi .lbl i{width:8px;height:8px;border-radius:2px;background:var(--c)}
.kpi .val{font-size:30px;font-weight:600;letter-spacing:-.02em;margin-top:6px;line-height:1.2}
.kpi .val small{font-size:14px;color:var(--muted);font-weight:500;margin-left:2px}
.kpi .foot{color:var(--faint);font-size:12px;margin-top:2px}
.kpi svg.spark{position:absolute;right:14px;bottom:14px;width:84px;height:28px;opacity:.9}

/* charts */
.chart{width:100%;display:block}
.legend{display:flex;gap:14px;font-size:12.5px;color:var(--muted);flex-wrap:wrap}
.legend span:before{content:"";display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px;background:var(--c)}
.axis{fill:var(--faint);font-size:11px}
.gridline{stroke:var(--line-2)}
.bar-anim{transform-box:fill-box;transform-origin:bottom;animation:grow .6s var(--ease)}
@keyframes grow{from{transform:scaleY(0)}}
.threat{display:grid;grid-template-columns:minmax(0,1fr) 120px 34px;gap:12px;align-items:center;padding:7px 0;font-size:13px}
.threat .n{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.threat .n b{font-weight:600}
.threat .t{height:6px;border-radius:6px;background:var(--line-2);overflow:hidden}
.threat .t i{display:block;height:100%;border-radius:6px;background:var(--block);transition:width .8s var(--ease)}
.threat .c{text-align:right;color:var(--muted);font-size:12.5px}
.sankey .node rect{rx:3}
.sankey .lbl{font-size:12px;fill:var(--text-2);paint-order:stroke;stroke:var(--surface);stroke-width:4px;stroke-linejoin:round}
.sankey .cnt{font-size:11px;fill:var(--muted)}
.sankey .lnk{opacity:.55;transition:opacity .2s}
.sankey .lnk:hover{opacity:.9}
.sankey .col{font-size:11px;fill:var(--faint);text-transform:uppercase;letter-spacing:.06em}
.empty{color:var(--faint);text-align:center;padding:48px 0;font-size:13.5px}

/* feed */
.tabs{display:flex;gap:4px;background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:3px}
.tab{border:0;background:none;padding:5px 11px;border-radius:7px;font-size:12.5px;color:var(--muted);font-weight:500}
.tab.on{background:var(--surface);color:var(--text);box-shadow:var(--shadow)}
.search{border:1px solid var(--line);background:var(--surface);border-radius:10px;padding:6px 11px;font:inherit;font-size:13px;
  color:var(--text);width:180px;outline:none}
.search:focus{border-color:var(--brand)}
.feed{max-height:640px;min-height:420px;overflow:auto;padding:6px 8px 8px}
.ev{display:grid;grid-template-columns:96px minmax(0,1fr) 74px 64px;gap:14px;align-items:center;padding:12px;border-radius:10px;
  cursor:pointer;transition:background .15s;border:0;background:none;width:100%;text-align:left}
.ev:hover,.ev.sel{background:var(--surface-2)}
.ev.sel{box-shadow:inset 3px 0 0 var(--brand)}
.ev + .ev{border-top:1px solid var(--line-2)}
.ev.fresh{animation:slide .5s var(--ease)}
@keyframes slide{from{opacity:0;transform:translateY(-6px);background:var(--brand-soft)}to{opacity:1;transform:none}}
.badge{display:inline-flex;align-items:center;gap:6px;padding:3px 9px;border-radius:999px;font-size:12px;font-weight:600;justify-self:start;white-space:nowrap}
.badge:before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.b-ALLOW{color:var(--allow);background:var(--allow-bg)}.b-MONITOR{color:var(--mon);background:var(--mon-bg)}
.b-STEP_UP{color:var(--step);background:var(--step-bg)}.b-BLOCK{color:var(--block);background:var(--block-bg)}
.what{min-width:0}
.who{font-weight:500;display:flex;gap:6px;align-items:baseline;flex-wrap:wrap}
.who .arrow{color:var(--faint)}
.who .tool{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;color:var(--text-2)}
.via{font-size:12px;color:var(--brand);background:var(--brand-soft);padding:0 7px;border-radius:999px;font-weight:500}
.why{color:var(--muted);font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.risk{display:flex;flex-direction:column;gap:5px;font-size:12px;color:var(--muted)}
.meter{height:4px;border-radius:4px;background:var(--line-2);overflow:hidden}.meter i{display:block;height:100%}
.time{color:var(--faint);font-size:12px;text-align:right}

/* side */
.agent{display:grid;grid-template-columns:84px 1fr 40px;align-items:center;gap:12px;padding:7px 0}
.agent .n{font-size:13.5px;font-weight:500}
.agent .bar{height:6px;border-radius:6px;background:var(--line-2);overflow:hidden}
.agent .bar i{display:block;height:100%;border-radius:6px;transition:width .9s var(--ease),background .3s}
.agent .v{text-align:right;font-size:12.5px;color:var(--muted)}
.integ{display:flex;gap:14px;align-items:flex-start}
.shield{width:40px;height:40px;border-radius:12px;display:grid;place-items:center;background:var(--brand-soft);flex:none}
.shield svg{width:20px;height:20px;stroke:var(--brand);fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.integ.ok .shield{background:var(--allow-bg)}.integ.ok .shield svg{stroke:var(--allow)}
.integ.bad .shield{background:var(--block-bg)}.integ.bad .shield svg{stroke:var(--block)}
.integ .st{font-weight:600;font-size:14px}.integ .d{color:var(--muted);font-size:13px;margin-top:2px}
.checks{display:grid;grid-template-columns:1fr 1fr;gap:6px 12px;margin-top:14px;font-size:12.5px;color:var(--muted)}
.checks span:before{content:"✓";color:var(--allow);font-weight:700;margin-right:6px}
.integ.bad~.checks span:before{content:"•";color:var(--faint)}
.switch{display:flex;align-items:center;gap:8px;margin-top:14px;font-size:12.5px;color:var(--muted)}
.run{display:flex;align-items:center;gap:10px;padding:9px 0;font-size:13px}
.run + .run{border-top:1px solid var(--line-2)}
.run .id{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:var(--text-2);width:80px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.run .a{flex:1;color:var(--muted)}
.tag{font-size:11.5px;padding:1px 7px;border-radius:999px;border:1px solid var(--line);color:var(--muted);white-space:nowrap}
.tag.warn{border-color:transparent;background:var(--mon-bg);color:var(--mon)}
.tag.bad{border-color:transparent;background:var(--block-bg);color:var(--block)}

/* drawers */
#scrim{position:fixed;inset:0;background:rgba(8,12,20,.35);opacity:0;visibility:hidden;transition:.3s;z-index:40}
.drawer{position:fixed;top:0;right:0;bottom:0;width:min(600px,94vw);background:var(--surface);z-index:41;transform:translateX(100%);
  transition:transform .4s var(--ease),visibility .4s;display:flex;flex-direction:column;border-left:1px solid var(--line);visibility:hidden}
body.d-open #scrim{opacity:1;visibility:visible}
.drawer.on{transform:none;visibility:visible;box-shadow:-20px 0 40px rgba(16,24,40,.12)}
.drawer header{display:flex;align-items:center;gap:10px;padding:18px 24px;border-bottom:1px solid var(--line)}
.drawer header h3{margin:0;font-size:16px;font-weight:600}
.drawer .body{overflow:auto;flex:1;padding:8px 24px 28px}
.drawer pre{margin:0;padding:20px 24px;overflow:auto;flex:1;font-size:12.5px;line-height:1.6;color:var(--text-2);white-space:pre-wrap}
.fx-top{display:flex;align-items:flex-start;gap:16px;padding:18px 0;border-bottom:1px solid var(--line-2)}
.fx-top .who{font-size:16px}
.fx-risk{margin-left:auto;text-align:right}
.fx-risk b{display:block;font-size:28px;font-weight:600;letter-spacing:-.02em;line-height:1.1}
.fx-risk span{font-size:12px;color:var(--faint)}
.fx-sec{padding:16px 0;border-bottom:1px solid var(--line-2)}
.fx-sec:last-child{border-bottom:0}
.fx-sec h4{margin:0 0 8px;font-size:12px;font-weight:600;color:var(--faint);text-transform:uppercase;letter-spacing:.06em}
.fx-sec p{margin:0;color:var(--text-2)}
.chips span{display:inline-block;margin:0 6px 6px 0;padding:2px 9px;border-radius:999px;font-size:12px;border:1px solid var(--line);color:var(--text-2);background:var(--surface-2)}
.chips.tax span{border-color:transparent;background:var(--brand-soft);color:var(--brand)}
.sig{display:grid;grid-template-columns:minmax(0,1fr) 140px 40px;gap:12px;align-items:center;padding:5px 0;font-size:13px}
.sig .t{height:6px;border-radius:6px;background:var(--line-2);overflow:hidden}.sig .t i{display:block;height:100%;border-radius:6px}
.kv{display:grid;grid-template-columns:130px 1fr;gap:7px 14px;font-size:13px;margin:0}
.kv dt{color:var(--faint)}.kv dd{margin:0;color:var(--text-2);word-break:break-all}
.chain{display:flex;flex-direction:column;gap:6px}
.chain .blk{border:1px solid var(--line);border-radius:10px;padding:9px 12px;background:var(--surface-2)}
.chain .blk small{display:block;color:var(--faint);font-size:11px;text-transform:uppercase;letter-spacing:.05em}
.chain .link{align-self:center;color:var(--faint);font-size:12px;line-height:1}

#toast{position:fixed;left:50%;bottom:28px;transform:translate(-50%,20px);opacity:0;background:var(--text);color:var(--surface);
  padding:10px 16px;border-radius:10px;font-size:13.5px;transition:.35s var(--ease);z-index:90;box-shadow:0 10px 30px rgba(0,0,0,.18)}
#toast.on{opacity:1;transform:translate(-50%,0)}

@media (max-width:1240px){.r-kpi{grid-template-columns:repeat(3,minmax(0,1fr))}.r-2,.r-main{grid-template-columns:1fr}}
@media (max-width:680px){.r-kpi{grid-template-columns:repeat(2,minmax(0,1fr))}.product,.divider,#chainpill,#pverpill{display:none}
  .ev{grid-template-columns:86px minmax(0,1fr)}.risk,.time{display:none}.search{display:none}}
@media (prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}.reveal{opacity:1;transform:none}#intro{display:none}}
</style>
<script>try{const t=new URLSearchParams(location.search).get("theme")||localStorage.dwTheme||(matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");document.documentElement.dataset.theme=t}catch(e){}</script>
</head>
<body>
<div id="intro" aria-hidden="true"><div class="intro-inner">
  <svg class="gate" width="64" height="64" viewBox="0 0 32 32"><path d="M6 28V12a10 10 0 0 1 20 0v16"/><path d="M11 28V14a5 5 0 0 1 10 0v14"/><path d="M3 28h26"/><circle cx="16" cy="20" r="1.8"/></svg>
  <div class="intro-word">Dwarpal</div><div class="intro-line"><i></i></div><div class="intro-sub">Zero-trust broker for AI agents</div>
</div></div>

<nav><div class="nav-in">
  <div class="brand"><svg class="gate" width="26" height="26" viewBox="0 0 32 32"><path d="M6 28V12a10 10 0 0 1 20 0v16"/><path d="M11 28V14a5 5 0 0 1 10 0v14"/><path d="M3 28h26"/><circle cx="16" cy="20" r="1.8"/></svg>Dwarpal</div>
  <span class="divider"></span><span class="product">Security Operations</span>
  <span class="spacer"></span>
  <span class="pill"><span class="dot off" id="livedot"></span><span id="livetxt">Connecting</span></span>
  <span class="pill" id="chainpill" title="Audit chain, checked continuously"><span class="dot wait" id="chaindot"></span><span id="chaintxt">Chain not checked</span></span>
  <span class="pill" id="pverpill">Policy <span class="mono" id="pver">—</span></span>
  <button class="btn icon" id="theme" title="Switch theme" aria-label="Switch theme"><svg viewBox="0 0 24 24"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg></button>
  <button class="btn" onclick="showPolicy()">Policy</button>
  <button class="btn primary" onclick="verifyLog(true)">Verify audit log</button>
</div></nav>
<div id="banner"><div class="nav-in"><span id="bannertxt"></span><button class="x" onclick="banner.style.display='none'" aria-label="Dismiss">×</button></div></div>

<main>
  <div class="head reveal" style="--i:0"><div><h1>Overview</h1>
    <p class="lede">Every tool call your agents make, decided, explained and signed in real time.</p></div></div>

  <section class="row r-kpi">
    <div class="card kpi reveal" style="--i:1"><div class="lbl"><i style="--c:var(--text)"></i>Tool calls</div><div class="val num" id="k-calls">0</div><div class="foot">since broker start</div><svg class="spark" id="spark"></svg></div>
    <div class="card kpi reveal" style="--i:2"><div class="lbl"><i style="--c:var(--block)"></i>Blocked</div><div class="val num" id="k-BLOCK">0</div><div class="foot"><span id="p-BLOCK">0%</span> of calls · never executed</div></div>
    <div class="card kpi reveal" style="--i:3"><div class="lbl"><i style="--c:var(--step)"></i>Step-up</div><div class="val num" id="k-STEP_UP">0</div><div class="foot">sent to a human</div></div>
    <div class="card kpi reveal" style="--i:4"><div class="lbl"><i style="--c:var(--mon)"></i>Monitored</div><div class="val num" id="k-MONITOR">0</div><div class="foot"><span id="k-ALLOW">0</span> allowed outright</div></div>
    <div class="card kpi reveal" style="--i:5"><div class="lbl"><i style="--c:var(--brand)"></i>Sealed values</div><div class="val num" id="k-sealed">0</div><div class="foot"><span id="k-tripwires">0</span> tripwires fired</div></div>
    <div class="card kpi reveal" style="--i:6"><div class="lbl"><i style="--c:var(--allow)"></i>Decision latency</div><div class="val num"><span id="lat50">–</span><small>ms</small></div><div class="foot">p50 · p99 <span id="lat99">–</span> ms</div></div>
  </section>

  <section class="row r-2">
    <div class="card reveal" style="--i:7"><div class="card-h"><h2>Activity</h2>
      <div class="legend"><span style="--c:var(--allow)">Allow</span><span style="--c:var(--mon)">Monitor</span><span style="--c:var(--step)">Step-up</span><span style="--c:var(--block)">Block</span></div></div>
      <div class="card-b"><svg class="chart" id="activity" height="190"></svg></div></div>
    <div class="card reveal" style="--i:8"><div class="card-h"><h2>Threats detected</h2><span class="hint">OWASP · ATLAS, non-allowed calls</span></div>
      <div class="card-b" id="threats"></div></div>
  </section>

  <section class="row">
    <div class="card reveal" style="--i:9"><div class="card-h"><h2>Decision flow</h2><span class="hint" id="flowhint">agent → action → decision</span></div>
      <div class="card-b"><svg class="chart sankey" id="sankey" height="280"></svg></div></div>
  </section>

  <section class="row r-main">
    <div class="card reveal" style="--i:10">
      <div class="card-h"><h2>Live decisions</h2>
        <div style="display:flex;gap:10px;align-items:center">
          <input class="search" id="search" placeholder="Filter agent, tool, run…" aria-label="Filter decisions">
          <div class="tabs" id="tabs"><button class="tab on" data-f="">All</button><button class="tab" data-f="BLOCK">Blocked</button>
            <button class="tab" data-f="STEP_UP">Step-up</button><button class="tab" data-f="MONITOR">Monitored</button><button class="tab" data-f="ALLOW">Allowed</button></div></div></div>
      <div class="feed" id="feed"><div class="empty">Waiting for the first tool call…</div></div>
    </div>
    <aside class="side">
      <section class="card reveal" style="--i:11"><div class="card-h"><h2>Agent trust</h2><span class="hint">adaptive, 0–1</span></div><div class="card-b" id="gauges"></div></section>
      <section class="card reveal" style="--i:12"><div class="card-h"><h2>Audit integrity</h2><span class="hint" id="integago"></span></div>
        <div class="card-b"><div class="integ" id="integ"><div class="shield"><svg viewBox="0 0 24 24"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4"/></svg></div>
          <div><div class="st" id="integst">Not verified yet</div><div class="d" id="integd">Hash chain, every signature, the signed head and a replay of every decision.</div></div></div>
          <div class="checks"><span>SHA-256 chain</span><span>Ed25519 signatures</span><span>Signed head</span><span>Decision replay</span></div>
          <label class="switch"><input type="checkbox" id="auto" checked> Re-verify every 15 seconds</label></div></section>
      <section class="card reveal" style="--i:13"><div class="card-h"><h2>Recent runs</h2><span class="hint">most recent</span></div><div class="card-b" id="runs"></div></section>
    </aside>
  </section>
</main>

<div id="scrim" onclick="closeDrawers()"></div>
<aside class="drawer" id="fx" aria-label="Decision details"><header><h3>Decision</h3><span class="pill mono" id="fxseq"></span><span class="spacer"></span>
  <button class="btn" onclick="closeDrawers()">Close</button></header><div class="body" id="fxbody"></div></aside>
<aside class="drawer" id="pol" aria-label="Policy"><header><h3>Policy</h3><span class="pill mono" id="dver"></span><span class="spacer"></span>
  <button class="btn" onclick="reloadPolicy()">Reload</button><button class="btn" onclick="closeDrawers()">Close</button></header><pre id="poltext"></pre></aside>
<div id="toast"></div>

<script>
const q=location.search, api=p=>p+q, $=id=>document.getElementById(id);
const LBL={ALLOW:"Allow",MONITOR:"Monitor",STEP_UP:"Step-up",BLOCK:"Block"}, KEYS=["ALLOW","MONITOR","STEP_UP","BLOCK"];
const COL={ALLOW:"var(--allow)",MONITOR:"var(--mon)",STEP_UP:"var(--step)",BLOCK:"var(--block)"};
let events=[], byseq=new Map(), filter="", term="", shown={}, lastVerify=0, selected=null, timer=null;
const esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const tone=t=>t>.75?"var(--allow)":t>.4?"var(--mon)":"var(--block)";
const riskTone=r=>r>=.8?"var(--block)":r>=.5?"var(--step)":r>=.25?"var(--mon)":"var(--allow)";
const isCall=e=>!e.kind||e.kind==="tool_call";

function toast(m){const t=$("toast");t.textContent=m;t.classList.add("on");clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove("on"),2600)}
const REDUCED=matchMedia("(prefers-reduced-motion: reduce)").matches;
function count(el,to){if(!el)return;const from=shown[el.id]??0;shown[el.id]=to;if(from===to||REDUCED){el.textContent=to;return}
  const t0=performance.now();const f=n=>{const k=Math.min(1,(n-t0)/700),e=1-Math.pow(1-k,3);el.textContent=Math.round(from+(to-from)*e);if(k<1)requestAnimationFrame(f)};requestAnimationFrame(f)}
function why(e){let r=String(e.reason||"").replace(/^[A-Z][A-Z -]*: \S+ -> \S+ \(risk [\d.]+\)\.\s*/,"");const c=r.search(/ Rules: | Would be /);return c>0?r.slice(0,c):r}
function ago(ts){const s=Math.max(0,(Date.now()-Date.parse(ts))/1000);return s<5?"just now":s<60?Math.round(s)+"s ago":s<3600?Math.round(s/60)+"m ago":new Date(ts).toLocaleTimeString()}
function pct(a,p){if(!a.length)return null;const s=[...a].sort((x,y)=>x-y);return s[Math.min(s.length-1,Math.floor(p*s.length))]}
function svgEl(svg){const w=svg.clientWidth||svg.parentNode.clientWidth||600;return [w,+svg.getAttribute("height")]}

/* ---------- feed ---------- */
function row(e,fresh){const via=(e.on_behalf_of||[]).length?`<span class="via">for ${esc(e.on_behalf_of.join(", "))}</span>`:"";const r=+e.risk_score||0;
  return `<button class="ev${fresh?" fresh":""}${selected===e.seq?" sel":""}" data-seq="${e.seq}">
    <span class="badge b-${e.decision}">${LBL[e.decision]||e.decision}</span>
    <div class="what"><div class="who">${esc(e.agent)}<span class="arrow">→</span><span class="tool">${esc(e.tool)}</span>${via}</div>
      <div class="why">${esc(why(e))||"No risk signals; the policy permits this call."}</div></div>
    <div class="risk"><span class="num">risk ${r.toFixed(2)}</span><span class="meter"><i style="width:${r*100}%;background:${riskTone(r)}"></i></span></div>
    <span class="time" data-ts="${esc(e.ts)}">${ago(e.ts)}</span></button>`}
const match=e=>(!filter||e.decision===filter)&&(!term||`${e.agent} ${e.tool} ${e.run_id} ${e.reason}`.toLowerCase().includes(term));
function renderFeed(){const l=events.filter(match);$("feed").innerHTML=l.length?l.slice(0,200).map(e=>row(e,false)).join(""):`<div class="empty">No matching decisions yet.</div>`}
function add(e){if(!isCall(e)||byseq.has(e.seq))return false;byseq.set(e.seq,e);events.unshift(e);
  if(events.length>600)byseq.delete(events.pop().seq);
  if(match(e)){const f=$("feed");if(f.querySelector(".empty"))f.innerHTML="";f.insertAdjacentHTML("afterbegin",row(e,true));if(f.children.length>200)f.lastElementChild.remove()}
  return true}

/* ---------- charts ---------- */
function activity(){const svg=$("activity"),[W,H]=svgEl(svg),B=30,step=10000,now=Date.now(),pad={l:28,b:20,t:6};
  const buckets=Array.from({length:B},()=>({ALLOW:0,MONITOR:0,STEP_UP:0,BLOCK:0}));
  for(const e of events){const i=B-1-Math.floor((now-Date.parse(e.ts))/step);if(i>=0&&i<B&&buckets[i][e.decision]!=null)buckets[i][e.decision]++}
  const max=Math.max(4,...buckets.map(b=>KEYS.reduce((a,k)=>a+b[k],0))),iw=W-pad.l,ih=H-pad.b-pad.t,bw=iw/B;
  let out="";for(const g of [0,.5,1]){const y=pad.t+ih*(1-g);out+=`<line class="gridline" x1="${pad.l}" x2="${W}" y1="${y}" y2="${y}"/><text class="axis" x="0" y="${y+4}">${Math.round(max*g)}</text>`}
  buckets.forEach((b,i)=>{let y=pad.t+ih;for(const k of KEYS){if(!b[k])continue;const h=b[k]/max*ih;y-=h;
    out+=`<rect class="${i===B-1?"bar-anim":""}" x="${pad.l+i*bw+2}" y="${y}" width="${Math.max(1,bw-4)}" height="${h}" rx="2" fill="${COL[k]}"/>`}});
  out+=`<text class="axis" x="${pad.l}" y="${H-4}">−5 min</text><text class="axis" x="${W}" y="${H-4}" text-anchor="end">now</text>`;svg.innerHTML=out}

function spark(){const svg=$("spark"),W=84,H=28,B=20,step=15000,now=Date.now(),c=Array(B).fill(0);
  for(const e of events){const i=B-1-Math.floor((now-Date.parse(e.ts))/step);if(i>=0&&i<B)c[i]++}
  const m=Math.max(1,...c),pts=c.map((v,i)=>`${i/(B-1)*W},${H-2-v/m*(H-4)}`).join(" ");
  svg.innerHTML=`<polyline points="${pts}" fill="none" stroke="var(--brand)" stroke-width="1.6" stroke-linejoin="round"/>`}

function threats(){const c=new Map();let n=0;for(const e of events){if(e.decision==="ALLOW")continue;n++;for(const t of e.taxonomy||[])c.set(t,(c.get(t)||0)+1)}
  const top=[...c].sort((a,b)=>b[1]-a[1]).slice(0,6),m=top[0]?.[1]||1;
  $("threats").innerHTML=top.length?top.map(([t,v])=>{const[id,...rest]=t.split(" ");return `<div class="threat"><span class="n" title="${esc(t)}"><b>${esc(id)}</b> ${esc(rest.join(" "))}</span>
    <span class="t"><i style="width:${v/m*100}%"></i></span><span class="c num">${v}</span></div>`}).join(""):`<div class="empty">No threats in the recent window.</div>`}

function sankey(){const svg=$("sankey"),[W,H]=svgEl(svg),ev=events.slice(0,400),N=ev.length;
  if(!N){svg.innerHTML=`<text x="${W/2}" y="${H/2}" text-anchor="middle" class="axis">Waiting for traffic…</text>`;return}
  $("flowhint").textContent=`last ${N} calls · agent → action → decision`;
  const cols=[{},{},{}],links=[new Map(),new Map()],act=e=>e.action&&e.action!=="unknown"?e.action:"other";
  for(const e of ev){const k=[e.agent||"unverified",act(e),e.decision];k.forEach((x,i)=>cols[i][x]=(cols[i][x]||0)+1);
    for(const i of [0,1]){const id=k[i]+"\u0000"+k[i+1];links[i].set(id,(links[i].get(id)||0)+1)}}
  const order=[Object.keys(cols[0]).sort((a,b)=>cols[0][b]-cols[0][a]),["read","write","egress","other"].filter(x=>cols[1][x]),KEYS.filter(x=>cols[2][x])];
  const top=22,bot=8,gap=10,nw=10,maxn=Math.max(...order.map(o=>o.length)),k=(H-top-bot-gap*(maxn-1))/N;
  const xs=[110,W/2-nw/2,W-120],pos=order.map((o,i)=>{const tot=N*k+gap*(o.length-1);let y=top+(H-top-bot-tot)/2;const m={};
    for(const n of o){const h=cols[i][n]*k;m[n]={y,h,out:y,inn:y};y+=h+gap}return m});
  const fill=(i,a,b)=>i===1?COL[b]:"var(--flow)";let out="";
  ["Agent","Action","Decision"].forEach((t,i)=>out+=`<text class="col" x="${xs[i]+(i===2?nw:0)}" y="12" text-anchor="${i===0?"end":i===1?"middle":"start"}" dx="${i===0?nw:i===1?nw/2:0}">${t}</text>`);
  for(const i of [0,1]){const ord=[...links[i]].sort((a,b)=>{const[sa,ta]=a[0].split("\u0000"),[sb,tb]=b[0].split("\u0000");
      return order[i].indexOf(sa)-order[i].indexOf(sb)||order[i+1].indexOf(ta)-order[i+1].indexOf(tb)});
    for(const[id,v]of ord){const[s,t]=id.split("\u0000"),S=pos[i][s],T=pos[i+1][t],h=v*k,x0=xs[i]+nw,x1=xs[i+1],xm=(x0+x1)/2,y0=S.out,y1=T.inn;S.out+=h;T.inn+=h;
      out+=`<path class="lnk" fill="${fill(i,s,t)}" d="M${x0},${y0}C${xm},${y0} ${xm},${y1} ${x1},${y1}L${x1},${y1+h}C${xm},${y1+h} ${xm},${y0+h} ${x0},${y0+h}Z"><title>${esc(s)} → ${esc(t)}: ${v}</title></path>`}}
  order.forEach((o,i)=>o.forEach(n=>{const p=pos[i][n],c=i===2?COL[n]:i===1?"var(--brand)":"var(--text-2)";
    const lx=i===0?xs[i]-8:xs[i]+nw+8,anc=i===0?"end":"start",label=i===2?LBL[n]:n;
    out+=`<g class="node"><rect x="${xs[i]}" y="${p.y}" width="${nw}" height="${Math.max(2,p.h)}" fill="${c}"/>
      <text class="lbl" x="${lx}" y="${p.y+p.h/2+4}" text-anchor="${anc}">${esc(label)} <tspan class="cnt">${cols[i][n]}</tspan></text></g>`}));
  svg.innerHTML=out}

function charts(){activity();spark();threats();sankey();
  const lat=events.map(e=>+e.latency_ms).filter(x=>x>=0);const p50=pct(lat,.5),p99=pct(lat,.99);
  $("lat50").textContent=p50==null?"–":p50<10?p50.toFixed(1):Math.round(p50);$("lat99").textContent=p99==null?"–":p99<10?p99.toFixed(1):Math.round(p99)}

/* ---------- forensic drawer ---------- */
function openFx(seq){const e=byseq.get(+seq);if(!e)return;selected=e.seq;
  document.querySelectorAll(".ev.sel").forEach(x=>x.classList.remove("sel"));document.querySelector(`.ev[data-seq="${e.seq}"]`)?.classList.add("sel");
  const r=+e.risk_score||0,sig=Object.entries(e.signals||{}).sort((a,b)=>b[1]-a[1]);
  const via=(e.on_behalf_of||[]).length?`<span class="via">for ${esc(e.on_behalf_of.join(", "))}</span>`:"";
  $("fxseq").textContent="seq "+e.seq;
  $("fxbody").innerHTML=`<div class="fx-top"><div><span class="badge b-${e.decision}">${LBL[e.decision]}</span>
      <div class="who" style="margin-top:10px">${esc(e.agent)}<span class="arrow">→</span><span class="tool">${esc(e.tool)}</span>${via}</div>
      <div class="hint" style="margin-top:4px">${new Date(e.ts).toLocaleString()} · ${e.executed?"executed":"not executed"}${e.approved===true?" · approved by a human":e.approved===false?" · approval not granted":""}</div></div>
    <div class="fx-risk"><b class="num" style="color:${riskTone(r)}">${r.toFixed(2)}</b><span>risk score</span></div></div>
   <div class="fx-sec"><h4>Why</h4><p>${esc(why(e))||"No risk signals; the policy permits this call."}</p></div>
   ${e.counterfactual?`<div class="fx-sec"><h4>What would change it</h4><p>${esc(e.counterfactual)}</p></div>`:""}
   ${e.remediation?`<div class="fx-sec"><h4>Next step</h4><p>${esc(e.remediation)}</p></div>`:""}
   ${sig.length?`<div class="fx-sec"><h4>Risk signals</h4>${sig.map(([k,v])=>`<div class="sig"><span class="mono">${esc(k)}</span><span class="t"><i style="width:${v*100}%;background:${riskTone(v)}"></i></span><span class="num hint">${(+v).toFixed(2)}</span></div>`).join("")}</div>`:""}
   ${(e.taxonomy||[]).length?`<div class="fx-sec"><h4>Threat taxonomy</h4><div class="chips tax">${e.taxonomy.map(t=>`<span>${esc(t)}</span>`).join("")}</div></div>`:""}
   ${(e.policy_ids||[]).length?`<div class="fx-sec"><h4>Policy ids</h4><div class="chips">${e.policy_ids.map(t=>`<span class="mono">${esc(t)}</span>`).join("")}</div></div>`:""}
   <div class="fx-sec"><h4>Context</h4><dl class="kv">
     <dt>Run</dt><dd class="mono">${esc(e.run_id)}</dd><dt>Resource</dt><dd class="mono">${esc(e.resource||"—")}</dd>
     <dt>Data class</dt><dd>${esc(e.classification||"—")}</dd><dt>Action</dt><dd>${esc(e.action||"—")}</dd>
     <dt>Run trust</dt><dd class="num">${e.trust_score!=null?(+e.trust_score).toFixed(2):"—"}</dd><dt>Agent trust</dt><dd class="num">${e.agent_trust!=null?(+e.agent_trust).toFixed(2):"—"}</dd>
     <dt>Decision time</dt><dd class="num">${e.latency_ms!=null?e.latency_ms+" ms":"—"}</dd><dt>Policy</dt><dd class="mono">${esc(e.policy_version)}</dd></dl></div>
   <div class="fx-sec"><h4>Evidence</h4><div class="chain">
     <div class="blk"><small>previous record</small><span class="mono">${esc((e.prev_hash||"—").slice(0,32))}…</span></div><div class="link">↓ SHA-256 chain</div>
     <div class="blk"><small>this record · signed by key ${esc(e.kid||"—")}</small><span class="mono">${esc((e.hash||"—").slice(0,32))}…</span></div>
     <div class="blk"><small>engine input digest · replayable</small><span class="mono">${esc((e.input_digest||"—").slice(0,32))}…</span></div></div>
     <p class="hint" style="margin-top:10px">Re-check offline: <span class="mono">dwarpal explain LOG ${e.seq}</span> · <span class="mono">dwarpal verify LOG --replay</span></p></div>`;
  history.replaceState(null,"","#d-"+e.seq);$("pol").classList.remove("on");$("fx").classList.add("on");document.body.classList.add("d-open")}
function closeDrawers(){for(const d of ["fx","pol"])$(d).classList.remove("on");document.body.classList.remove("d-open");selected=null;
  if(location.hash)history.replaceState(null,"",location.pathname+location.search);
  document.querySelectorAll(".ev.sel").forEach(x=>x.classList.remove("sel"))}

/* ---------- state, stream, verify ---------- */
function tripwire(e){$("banner").style.display="block";
  $("bannertxt").innerHTML=`<b>Tripwire fired.</b> ${esc(e.agent)} tried to send a decoy secret through ${esc(e.tool)} (run ${esc(String(e.run_id).slice(0,12))}). The run is locked down and its trust set to 0.`}
async function refresh(){const s=await (await fetch(api("/dashboard/api/state"))).json();const st=s.stats;
  count($("k-calls"),st.calls||0);for(const k of [...KEYS,"sealed","tripwires"])count($("k-"+k),st[k]||0);
  $("p-BLOCK").textContent=st.calls?Math.round((st.BLOCK||0)/st.calls*100)+"%":"0%";
  $("pver").textContent=s.policy.version+(s.policy.error?" · reload rejected":"");$("dver").textContent=s.policy.version;
  $("gauges").innerHTML=s.agents.map(a=>{const t=s.trust[a]??1;return `<div class="agent"><span class="n">${esc(a)}</span><span class="bar"><i style="width:${t*100}%;background:${tone(t)}"></i></span><span class="v num">${t.toFixed(2)}</span></div>`}).join("");
  $("runs").innerHTML=s.runs.slice(0,7).map(r=>`<div class="run"><span class="id" title="${esc(r.run)}">${esc(r.run)}</span><span class="a">${esc(r.agent)}</span>
    ${r.lockdown?'<span class="tag bad">locked</span>':r.exposed?'<span class="tag warn">exposed</span>':'<span class="tag">clean</span>'}<span class="num hint">${r.calls} call${r.calls===1?"":"s"}</span></div>`).join("")||'<div class="empty" style="padding:20px 0">No runs yet.</div>';
  let added=false;for(const e of s.events.slice().reverse())if(isCall(e)&&!byseq.has(e.seq)){byseq.set(e.seq,e);events.push(e);added=true;
    if(e.tripwire&&Date.now()-Date.parse(e.ts)<60000)tripwire(e)}  // the stream and this poll race: whichever sees it first raises the alert
  if(added){events.sort((a,b)=>b.seq-a.seq);renderFeed()}charts();return s}
function connect(){const es=new EventSource(api("/dashboard/api/events"));
  es.onopen=()=>{$("livedot").className="dot live";$("livetxt").textContent="Live"};
  es.onerror=()=>{$("livedot").className="dot off";$("livetxt").textContent="Reconnecting"};
  es.onmessage=m=>{const e=JSON.parse(m.data);if(add(e)&&e.tripwire)tripwire(e);clearTimeout(timer);timer=setTimeout(refresh,200)}}
async function verifyLog(manual){const box=$("integ");if(manual){box.className="integ";$("integst").textContent="Verifying…"}
  try{const r=await (await fetch(api("/dashboard/api/verify"),{method:"POST"})).json();lastVerify=Date.now();
    if(r.ok){box.className="integ ok";$("integst").textContent="Intact";
      $("integd").textContent=`${r.stats.records} records · ${r.stats.replayed} decisions replayed · ${r.stats.mismatches} mismatches`;
      $("chaindot").className="dot";$("chaintxt").textContent=`Chain intact · ${r.stats.records}`;if(manual)toast("Audit log verified: intact")}
    else{box.className="integ bad";$("integst").textContent="Tampering detected";$("integd").textContent=r.problems[0]+(r.problems.length>1?` (+${r.problems.length-1} more)`:"");
      $("chaindot").className="dot bad";$("chaintxt").textContent="Chain broken";toast("Audit log failed verification")}
  }catch(err){$("chaindot").className="dot off";$("chaintxt").textContent="Check failed"}tick()}
function tick(){if(lastVerify)$("integago").textContent="checked "+ago(new Date(lastVerify).toISOString());
  document.querySelectorAll(".time[data-ts]").forEach(el=>el.textContent=ago(el.dataset.ts))}
async function reloadPolicy(){const r=await (await fetch(api("/dashboard/api/policy/reload"),{method:"POST"})).json();toast(r.error?"Reload rejected: "+r.error:"Policy "+r.version+" is active");refresh()}
async function showPolicy(){$("fx").classList.remove("on");$("pol").classList.add("on");document.body.classList.add("d-open");$("poltext").textContent="Loading…";
  $("poltext").textContent=await (await fetch(api("/dashboard/api/policy"))).text()}

/* ---------- wiring ---------- */
$("feed").addEventListener("click",e=>{const b=e.target.closest(".ev");if(b)openFx(b.dataset.seq)});
$("tabs").addEventListener("click",e=>{const b=e.target.closest(".tab");if(!b)return;for(const t of $("tabs").children)t.classList.toggle("on",t===b);filter=b.dataset.f;renderFeed()});
$("search").addEventListener("input",e=>{term=e.target.value.trim().toLowerCase();renderFeed()});
$("theme").addEventListener("click",()=>{const t=document.documentElement.dataset.theme==="dark"?"light":"dark";document.documentElement.dataset.theme=t;try{localStorage.dwTheme=t}catch(e){}charts()});
document.addEventListener("keydown",e=>{if(e.key==="Escape")closeDrawers()});
addEventListener("resize",()=>{clearTimeout(window._rz);window._rz=setTimeout(charts,150)});

async function init(){const quick=matchMedia("(prefers-reduced-motion: reduce)").matches;
  setTimeout(()=>{$("intro").classList.add("done");document.body.classList.add("ready");charts()},quick?0:1700);
  verifyLog(false);connect();const s=await refresh();const t=s.events.filter(e=>e.tripwire).pop();if(t)tripwire(t);
  const h=location.hash.match(/^#d-(\d+)$/);if(h)setTimeout(()=>openFx(h[1]),quick?0:1800)}
init();setInterval(refresh,5000);setInterval(charts,10000);setInterval(tick,5000);
setInterval(()=>{if($("auto").checked&&!document.hidden)verifyLog(false)},15000);
</script></body></html>"""
