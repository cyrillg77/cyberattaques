#!/usr/bin/env python3
"""Contrôle incidents.json avant envoi. Usage : python3 -I verifier.py"""
import json, re, sys, datetime as d
from urllib.parse import urlparse
T = {"Rançongiciel", "Vol de données", "Service coupé", "Intrusion", "Fraude"}
S = {"Associations et partis", "Commerce", "Éducation", "Énergie et eau", "Finance", "Industrie", "Médias", "Numérique", "Santé", "Secteur public", "Services", "Tourisme", "Transport"}
LANGUES = set("fr en es pt de it nl el ja ko zh ar he hi bn id ms th vi tl tr pl cs sk sl hr sr bg ro hu uk sv no da fi is et lv lt ca sq fa ur sw ru".split())
REFUSES = "ru su xn--p1ai by xn--90ais cn xn--fiqs8s ir kp er sa rt.com tass.com sputniknews.com sputnikglobe.com sputniknews.africa interfax.com news-pravda.com pravda-fr.com news-front.su southfront.press kaspersky.com kaspersky.fr securelist.com ptsecurity.com xinhuanet.com news.cn cgtn.com people.com.cn presstv.com tasnimnews.com farsnews.com mehrnews.com irna.ir kcna.kp alarabiya.net arabnews.com aawsat.com t.me telegram.org vk.com".split()  # médias russes et d'États en bas du classement RSF
PAYS_REFUSES = set("RU BY CN IR KP ER SA".split())
LIEN = r"https?://|www\.|\.onion"
err, avis = [], []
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
    if i.get("pays") in PAYS_REFUSES: e("pays refusé")
    if i.get("type") not in T: e("type")
    if i.get("secteur") not in S: e("secteur")
    if not i.get("texte") or len(i["texte"]) > 450: e("texte")
    if re.search(r"https?://|www\.|\.onion", i.get("texte", "") + n, re.I): e("lien dans le texte")
    if len(i.get("chiffre", "")) > 80: e("chiffre")
    det = i.get("detail", "")
    if not isinstance(det, str) or len(det) > 2500 or re.search(LIEN, det, re.I): e("detail")
    for c in i.get("chronologie", []):
        try:
            if d.date.fromisoformat(c["date"]) > auj or not 0 < len(c["fait"]) <= 240 or re.search(LIEN, c["fait"], re.I): e("chronologie")
        except Exception: e("chronologie")
    if len(i.get("chronologie", [])) > 10: e("plus de 10 dates")
    if len(det) < 400: avis.append(n)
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
        elif any(u.hostname == b or u.hostname.endswith("." + b) for b in REFUSES): e("source refusée : " + u.hostname)
        if s.get("langue") not in LANGUES: e("langue de la source")
noms = {i["victime"] for i in j["incidents"]}
for s in j.get("semaines", []):
    if not re.fullmatch(r"\d{4}-\d{2}", s.get("cle", "")) or not s.get("titre") or len(s["titre"]) > 110 or len(s.get("texte", "")) > 600 or s.get("vedette") not in noms:
        err.append("semaine " + s.get("cle", "?"))
ids = set()
for f in j.get("failles", []):
    n = "faille " + str(f.get("id"))
    if not re.fullmatch(r"[a-z0-9-]{3,80}", str(f.get("id"))) or f["id"] in ids: err.append(n + " : id")
    ids.add(f.get("id"))
    for k, m in (("nom", 120), ("produit", 60), ("texte", 700), ("concerne", 400), ("corriger", 400)):
        t = f.get(k)
        if not isinstance(t, str) or not t or len(t) > m or re.search(LIEN, t, re.I): err.append(f"{n} : {k}")
    if f.get("gravite") not in ("Critique", "Élevée", "Moyenne") or not isinstance(f.get("exploitee"), bool): err.append(n + " : gravite/exploitee")
    if not isinstance(f.get("duree", ""), str) or len(f.get("duree", "")) > 40: err.append(n + " : duree")
    if f.get("nature") not in ("Faille", "Panne") or (f.get("nature") == "Panne" and (not isinstance(f.get("resolue"), bool) or f.get("exploitee"))): err.append(n + " : nature/resolue")
    if any(not re.fullmatch(r"CVE-\d{4}-\d{4,7}", c) for c in f.get("cve", [])): err.append(n + " : cve")
    try:
        if d.date.fromisoformat(f["date"]) > auj: err.append(n + " : date")
    except Exception: err.append(n + " : date")
    if not f.get("sources"): err.append(n + " : aucune source")
    for s in f.get("sources", []):
        h = urlparse(s.get("url", "")).hostname or ""
        if not h or not s.get("nom") or s.get("langue") not in LANGUES or any(h == b or h.endswith("." + b) for b in REFUSES): err.append(n + " : source " + h)
GESTES = {"sauvegardes", "mots-de-passe", "site-internet-a-jour", "mails-frauduleux", "usurpation-adresse-mail"}
ids = set()
for c in j.get("contexte", []):
    n = "contexte " + str(c.get("id"))
    if not re.fullmatch(r"[a-z0-9-]{3,60}", str(c.get("id"))) or c["id"] in ids: err.append(n + " : id")
    ids.add(c.get("id"))
    for k, m in (("titre", 110), ("situation", 600), ("internet", 700), ("reserve", 500)):
        t = c.get(k)
        if not isinstance(t, str) or not t.strip() or len(t) > m or re.search(LIEN, t, re.I): err.append(n + " : " + k)
    try:
        if d.date.fromisoformat(c["maj"]) > auj: err.append(n + " : maj dans le futur")
    except Exception: err.append(n + " : maj")
    if not isinstance(c.get("gestes", []), list) or any(g not in GESTES for g in c.get("gestes", [])): err.append(n + " : gestes")
    hs = [(urlparse(s.get("url", "")).hostname or "") for s in c.get("sources", [])]
    if len(set(hs)) < 2 or len(hs) > 6: err.append(n + " : il faut 2 à 6 sources de sites différents")
    for h, s in zip(hs, c.get("sources", [])):
        if not h or not s.get("nom") or s.get("langue") not in LANGUES or any(h == b or h.endswith("." + b) for b in REFUSES): err.append(n + " : source " + h)
if len(j.get("contexte", [])) > 10: err.append("plus de 10 sujets de contexte")
if len(j.get("failles", [])) > 60: err.append("plus de 60 failles")
if avis: print("Sans détail suffisant (avis, pas une erreur) : " + ", ".join(avis))
print("\n".join(err) or f"OK : {len(j['incidents'])} incidents, {len(j.get('failles', []))} failles")
sys.exit(bool(err))
