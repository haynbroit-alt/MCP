"""EXP-01 — Longueur des identifiants Zyon.
Hypothèse : un hash tronqué à n bits donne une collision après environ sqrt(pi/2 * 2^n) essais.
Réfutation : si le ratio mesuré/théorie s'éloigne durablement de 1 pour n >= 28.
Durée : environ 1 minute, coût 0 €. Lancer : python3 experiences/exp01_collisions_id.py
"""
import hashlib, math, os, statistics

for n in (20, 24, 28, 32, 36):
    trials = []
    for _ in range(5 if n <= 32 else 2):
        seen, k = set(), 0
        while True:
            h = int.from_bytes(hashlib.sha256(os.urandom(32)).digest(), "big") >> (256 - n); k += 1
            if h in seen: break
            seen.add(h)
        trials.append(k)
    m, th = statistics.mean(trials), math.sqrt(math.pi / 2 * 2 ** n)
    print(f"n={n:2d} bits : collision après {m:>9.0f} essais (théorie {th:>9.0f}, ratio {m / th:.2f})")
for bits in (156, 256):
    print(f"ID de {bits} bits : collision ~2^{bits // 2}, préimage quantique (Grover) ~2^{bits // 2}"
          f" -> {'sous' if bits // 2 < 128 else 'atteint'} la cible NIST de 2^128")
