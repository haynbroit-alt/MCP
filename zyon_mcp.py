"""Pont MCP <-> Zyon. Le LLM voit 4 outils ; il ne peut JAMAIS créer ni modifier un mandat.
Les mandats sont émis par l'humain (wallet.json, hors du LLM) ; l'agent ne cite qu'un mandate_id.

Usage : zyon-mcp   (serveur MCP sur stdio ; à lancer par un client MCP, pas à la main)
Variables : ZYON_AGENT_KEY (défaut agent.key), ZYON_WALLET (défaut wallet.json), ZYON_PULSES (défaut battements.json), relatifs au dossier courant.
Outils : zyon_whoami() ; zyon_discover(url, expect_id="") ; zyon_list_mandates() ;
         zyon_call(url, capability, args, mandate_id="")"""
import json, os
from mcp.server.mcpserver import MCPServer
from zyon import Identity, ZyonClient, ZyonError

mcp = MCPServer("zyon-bridge")
_client = None
def _agent():                       # créée au premier usage : « zyon-mcp --help » ne crée aucune clé
    global _client
    if _client is None:
        _client = ZyonClient(Identity.load_or_create(os.environ.get("ZYON_AGENT_KEY", "agent.key")))
    return _client
WALLET = os.environ.get("ZYON_WALLET", "wallet.json")
PULSES = os.environ.get("ZYON_PULSES", "battements.json")   # battements de laisse posés par l'humain (jamais la graine)
_manifests = {}

def _wallet():
    try:
        with open(WALLET) as f: return json.load(f)
    except FileNotFoundError:
        return {}

@mcp.tool()
def zyon_whoami() -> dict:
    """Donne l'identité Zyon de cet agent. L'humain doit délivrer ses mandats à cet ID."""
    return {"agent_id": _agent().ident.id}

@mcp.tool()
def zyon_discover(url: str, expect_id: str = "") -> dict:
    """Découvre un service Zyon : vérifie la signature du manifeste et liste ses capacités (risk=read|write)."""
    try:
        m = _agent().discover(url, expect_id or None)
    except ZyonError as e:
        return {"ok": False, "error": str(e)}
    _manifests[url] = m
    return {"ok": True, "id": m["id"], "name": m["name"], "capabilities": m["capabilities"]}

@mcp.tool()
def zyon_list_mandates() -> dict:
    """Liste les mandats que l'humain a déposés (portée, plafond, expiration). Lecture seule."""
    return {mid: {"aud": m["body"]["aud"], "scope": m["body"]["scope"],
                  "max_amount": m["body"]["max_amount"], "exp": m["body"]["exp"]}
            for mid, m in _wallet().items()}

@mcp.tool()
def zyon_call(url: str, capability: str, args: dict, mandate_id: str = "") -> dict:
    """Appelle une capacité. Les capacités 'write' exigent un mandate_id présent dans le wallet de l'humain.
    Retourne un reçu signé, vérifié cryptographiquement."""
    if url not in _manifests:
        r = zyon_discover(url)
        if not r["ok"]: return r
    mandate = _wallet().get(mandate_id) if mandate_id else None
    if mandate_id and mandate is None:
        return {"ok": False, "error": "mandate_not_in_wallet"}
    try:
        pulse = None
        if mandate and "leash" in mandate.get("body", {}) and os.path.exists(PULSES):
            with open(PULSES) as f: pulse = json.load(f).get(mandate_id)
        rec = _agent().call(url, _manifests[url], capability, args, mandate, pulse)
    except ZyonError as e:
        return {"ok": False, "error": str(e)}
    return {"ok": True, "verified": True, "receipt": rec}

def main():
    import sys
    if any(x in ("-h", "--help", "help") for x in sys.argv[1:]):
        print(__doc__); return
    _agent(); mcp.run()

if __name__ == "__main__":
    main()
