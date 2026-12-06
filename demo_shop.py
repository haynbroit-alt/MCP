"""Service Zyon de démonstration (boutique fictive, aucun vrai paiement).
  python3 demo_shop.py PORT HUMAN_ZYON_ID[,AUTRE_ID]
"""
import sys, time
from zyon import Identity, ZyonError, ZyonService

stock = {"casque": 3, "clavier": 5}
prices = {"casque": 40.0, "clavier": 25.0}

def search(query: str = ""):
    return [{"item": k, "price": prices[k], "stock": v} for k, v in stock.items() if query in k]

def buy(item: str, amount: float):
    if item not in stock:             raise ZyonError("unknown_item")
    if stock[item] <= 0:              raise ZyonError("out_of_stock")
    if float(amount) != prices[item]: raise ZyonError("price_mismatch")
    stock[item] -= 1
    return {"order": f"CMD-{int(time.time())}-{item}", "charged": prices[item]}

if __name__ == "__main__":
    port, trusted = int(sys.argv[1]), sys.argv[2].split(",")
    svc = ZyonService("Boutique démo Zyon", {
        "search": {"fn": search, "risk": "read", "description": "chercher un produit (prix, stock)"},
        "buy": {"fn": buy, "risk": "write", "description": "acheter un produit ; amount = prix exact"}},
        trusted, Identity.load_or_create("shop.key"), "shop_state.json")
    print("Service", svc.ident.id, "sur", svc.serve(port), flush=True)
    while True: time.sleep(3600)
