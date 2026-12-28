#!/usr/bin/env python3
"""Contrôle incidents.json avant envoi. Usage : python3 -I verifier.py"""
import json, re, sys, datetime as d
from urllib.parse import urlparse
T = {"Rançongiciel", "Vol de données", "Service coupé", "Intrusion", "Fraude"}
S = {"Associations et partis", "Commerce", "Éducation", "Énergie et eau", "Finance", "Industrie", "Médias", "Numérique", "Santé", "Secteur public", "Services", "Tourisme", "Transport"}
err = []
j = json.load(open("incidents.json", encoding="utf-8"))
d.datetime.fromisoformat(j["genere"])
auj = d.date.today()
vus = []
if not j["incidents"]: err.append("aucun incident")
if len(j["incidents"]) > 300: err.append("plus de 300 incidents")
for i in j["incidents"]:
    n = i.get("victime", "?")
    def e(m): err.append(f"{n} : {m}")
    if not n.strip() or len(n) > 120: e("nom")
    if not re.fullmatch("[A-Z]{2}", i.get("pays", "")): e("pays")
    if i.get("type") not in T: e("type")
    if i.get("secteur") not in S: e("secteur")
    if not i.get("texte") or len(i["texte"]) > 450: e("texte")
    if re.search(r"https?://|www\.|\.onion", i.get("texte", "") + n, re.I): e("lien dans le texte")
    if len(i.get("chiffre", "")) > 80: e("chiffre")
    if not isinstance(i.get("reconnu"), bool) or not isinstance(i.get("conteste"), bool): e("reconnu/conteste")
    try:
        if not (-90 <= float(i["lat"]) <= 90 and -180 <= float(i["lon"]) <= 180) or (i["lat"], i["lon"]) == (0, 0): e("coordonnées")
    except Exception: e("coordonnées")
    try:
        q = d.date.fromisoformat(i["date"])
        if not auj - d.timedelta(31) <= q <= auj: e("date hors des 31 jours")
        for v, p, r in vus:
            if v == n.lower() and p == i["pays"] and abs((q - r).days) < 21: e("doublon")
        vus.append((n.lower(), i["pays"], q))
    except Exception: e("date")
    if not i.get("sources"): e("aucune source")
    for s in i.get("sources", []):
        u = urlparse(s.get("url", ""))
        if u.scheme != "https" and u.scheme != "http" or not u.hostname or u.hostname.endswith(".onion") or not s.get("nom"): e("source")
noms = {i["victime"] for i in j["incidents"]}
for s in j.get("semaines", []):
    if not re.fullmatch(r"\d{4}-\d{2}", s.get("cle", "")) or not s.get("titre") or len(s["titre"]) > 110 or len(s.get("texte", "")) > 600 or s.get("vedette") not in noms:
        err.append("semaine " + s.get("cle", "?"))
print("\n".join(err) or f"OK : {len(j['incidents'])} incidents")
sys.exit(bool(err))
