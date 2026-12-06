"""Démo de bout en bout, 4 processus séparés : boutique / portefeuille humain (CLI) / agent MCP / agent voleur."""
import asyncio, json, os, shutil, subprocess, sys, tempfile, time, urllib.request
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = tempfile.mkdtemp()
for f in ("zyon.py", "zyon_mcp.py", "zyon_wallet.py", "demo_shop.py", "zyon_langage.py"):
    shutil.copy(os.path.join(HERE, f), WORK)
PY, PORT = sys.executable, 18765
URL = f"http://127.0.0.1:{PORT}"
ENV = {**os.environ, "ZYON_WALLET": os.path.join(WORK, "wallet.json")}

PASS = FAIL = 0
def check(n, c):
    global PASS, FAIL; PASS += bool(c); FAIL += (not c); print("OK   " if c else "ECHEC", n)

def wallet(*a):
    return subprocess.run([PY, "zyon_wallet.py", *a], cwd=WORK, env=ENV, capture_output=True, text=True).stdout.strip()

human_id = wallet("id")
shop = subprocess.Popen([PY, "demo_shop.py", str(PORT), human_id], cwd=WORK, stdout=subprocess.PIPE, text=True)
for _ in range(50):
    try: urllib.request.urlopen(URL + "/.well-known/zyon.json", timeout=1); break
    except Exception: time.sleep(0.1)

async def agent_session(key_name, fn):
    p = StdioServerParameters(command=PY, args=["zyon_mcp.py"], cwd=WORK,
                              env={**ENV, "ZYON_AGENT_KEY": os.path.join(WORK, key_name)})
    async with stdio_client(p) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            async def call(n, a=None):
                return json.loads((await s.call_tool(n, a or {})).content[0].text)
            return await fn(s, call)

async def main():
    # 1) l'agent légitime donne son ID ; l'humain délivre 2 mandats HORS du LLM
    async def step1(s, call):
        tools = {t.name for t in (await s.list_tools()).tools}
        check("4 outils MCP, aucun ne crée de mandat", tools == {"zyon_whoami", "zyon_discover", "zyon_list_mandates", "zyon_call"})
        return (await call("zyon_whoami"))["agent_id"]
    agent_id = await agent_session("agent.key", step1)
    out = wallet("issue", URL, agent_id, "buy", "50", "3600", "m1")
    wallet("issue", URL, agent_id, "buy", "50", "3600", "m2")
    wallet("issue", URL, agent_id, "buy", "50", "3600", "m3")
    check("l'humain délivre des mandats via sa CLI", out.startswith("mandat m1"))

    # 2) l'agent travaille
    async def step2(s, call):
        d = await call("zyon_discover", {"url": URL})
        check("découverte via MCP", d["ok"] and len(d["capabilities"]) == 2)
        r = await call("zyon_call", {"url": URL, "capability": "search", "args": {"query": "casque"}})
        check("lecture libre + reçu vérifié", r["ok"] and r["receipt"]["result"][0]["price"] == 40.0)
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "casque", "amount": 40.0}})
        check("achat sans mandat refusé", r.get("error") == "mandate_missing")
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "casque", "amount": 40.0}, "mandate_id": "invente"})
        check("mandat inventé par le LLM refusé", r.get("error") == "mandate_not_in_wallet")
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "casque", "amount": 900.0}, "mandate_id": "m1"})
        check("plafond 50 € tenu face à 900 €", r.get("error") == "mandate_amount_exceeded")
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "casque", "amount": 40.0}, "mandate_id": "m1"})
        check("achat 40 € sous mandat -> reçu signé", r["ok"] and r["receipt"]["result"]["charged"] == 40.0)
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "casque", "amount": 40.0}, "mandate_id": "m1"})
        check("rejeu refusé", r.get("error") == "mandate_replayed")
    await agent_session("agent.key", step2)

    # 3) un autre agent (autre clé) vole le portefeuille entier
    async def step3(s, call):
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "casque", "amount": 40.0}, "mandate_id": "m2"})
        check("agent voleur avec le wallet complet refusé", r.get("error") == "agent_not_mandate_holder")
    await agent_session("voleur.key", step3)

    # 4) l'humain révoque m3 avant usage
    wpath = os.path.join(WORK, "wallet.json")
    copie = json.load(open(wpath))["m3"]          # quelqu'un a gardé une copie de m3
    wallet("revoke", URL, "m3")
    w = json.load(open(wpath))
    check("révocation retire m3 du wallet", "m3" not in w)
    w["m3_copie"] = copie; json.dump(w, open(wpath, "w"))
    async def step4(s, call):
        m = await call("zyon_list_mandates")
        check("l'agent voit m1, m2, m3_copie", set(m) == {"m1", "m2", "m3_copie"})
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "clavier", "amount": 25.0}, "mandate_id": "m3_copie"})
        check("copie d'un mandat révoqué refusée par le service", r.get("error") == "mandate_revoked")
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "clavier", "amount": 25.0}, "mandate_id": "m2"})
        check("m2 toujours valable pour le vrai agent", r["ok"])
    await agent_session("agent.key", step4)

    # 5) laisse : l'agent n'agit que si l'humain a posé le battement du jour
    svc_id = json.load(urllib.request.urlopen(URL + "/.well-known/zyon.json"))["body"]["id"]
    with open(os.path.join(WORK, "l1.zml"), "w") as f:
        f.write(f"mandat\nagent {agent_id}\nservice {svc_id}\nautorise buy\nplafond 50\nduree 1h\nlaisse 30 x 1j\n")
    out = wallet("zml", "l1.zml", "l1")
    check("ZML avec laisse signé et relu (la laisse est affichée)", "laisse   30 x 1j" in out)
    async def step5(s, call):
        r = await call("zyon_call", {"url": URL, "capability": "buy", "args": {"item": "casque", "amount": 40.0}, "mandate_id": "l1"})
        return r
    r = await agent_session("agent.key", step5)
    check("laisse : sans battement de l'humain, l'agent est bloqué", r.get("error") == "leash_pulse_missing")
    wallet("pulse", "l1")
    r = await agent_session("agent.key", step5)
    check("laisse : battement du jour posé -> achat accepté", r.get("ok") is True)
    graine = json.load(open(os.path.join(WORK, "laisse.json")))["l1"]
    lu_par_agent = open(os.path.join(WORK, "wallet.json")).read() + open(os.path.join(WORK, "battements.json")).read()
    check("adversarial : la graine de laisse n'est dans aucun fichier lu par l'agent", graine not in lu_par_agent)

try:
    asyncio.run(main())
finally:
    shop.terminate()
print(f"\n{PASS} OK / {FAIL} ECHEC"); raise SystemExit(FAIL)
