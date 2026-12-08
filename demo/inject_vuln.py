"""
Démo DevSecOps : injecte (ou retire) une injection SQL volontaire dans app/app.py.

  python demo/inject_vuln.py           -> injecte la vulnérabilité
  python demo/inject_vuln.py --revert  -> restaure le code sécurisé
"""
import re
import sys
from pathlib import Path

APP = Path(__file__).resolve().parent.parent / "app" / "app.py"

SAFE = '''        # --- SEARCH-QUERY-START ---
        rows = db.execute(
            "SELECT * FROM messages WHERE recipient = ? AND (subject LIKE ? OR body LIKE ?) ORDER BY id DESC",
            (user, f"%{q}%", f"%{q}%"),
        ).fetchall()
        # --- SEARCH-QUERY-END ---'''

VULN = '''        # --- SEARCH-QUERY-START ---
        # VULNERABILITE VOLONTAIRE (demo) : requete SQL construite avec une f-string
        rows = db.execute(
            f"SELECT * FROM messages WHERE recipient = '{user}' AND (subject LIKE '%{q}%' OR body LIKE '%{q}%') ORDER BY id DESC"
        ).fetchall()
        # --- SEARCH-QUERY-END ---'''

PATTERN = re.compile(r"        # --- SEARCH-QUERY-START ---.*?        # --- SEARCH-QUERY-END ---", re.S)

revert = "--revert" in sys.argv
source = APP.read_text(encoding="utf-8")
if not PATTERN.search(source):
    sys.exit("Marqueurs SEARCH-QUERY introuvables dans app/app.py")
APP.write_text(PATTERN.sub(lambda _m: SAFE if revert else VULN, source), encoding="utf-8")
print("Code sécurisé restauré (requête paramétrée)." if revert
      else "Vulnérabilité injectée : injection SQL dans la route /search.")