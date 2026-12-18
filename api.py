"""
AI Malicious URL Radar API v2.0
Heuristic URL analysis: lexical features + brand impersonation + optional
WHOIS (domain age) and Google Safe Browsing lookups.
Env vars (optional): ENABLE_WHOIS=1, GSB_API_KEY=<key>
"""
import ipaddress, json, logging, math, os, re, socket, ssl, threading, time
import urllib.error, urllib.request
from html.parser import HTMLParser
from datetime import datetime, timezone
from typing import Dict, List
from urllib.parse import urljoin, urlparse

from pathlib import Path
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse
try:
    import numpy as np
    from sklearn.feature_extraction.text import HashingVectorizer
except Exception:  # ML is optional
    np = None
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("radar")

SUSPICIOUS, MALICIOUS = 30, 60
SUSPICIOUS_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "work", "buzz", "icu", "rest", "cyou"}
KEYWORDS = ["login", "signin", "verify", "secur", "update", "account", "confirm", "password", "wallet", "bank", "auth", "billing"]
BRANDS = {  # brand keyword -> official registered domains
    "paypal": ["paypal.com", "paypalobjects.com"], "apple": ["apple.com", "icloud.com", "mzstatic.com"],
    "google": ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "google.com.sa", "withgoogle.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "microsoftonline.com", "office365.com", "windows.net", "azure.com"],
    "amazon": ["amazon.com", "amazon.sa", "amazon.ae", "amazonaws.com", "amazon.co.uk", "amazon.eg"],
    "facebook": ["facebook.com", "fb.com", "messenger.com"], "netflix": ["netflix.com", "nflxso.net"],
    "instagram": ["instagram.com", "cdninstagram.com"], "alrajhi": ["alrajhibank.com.sa"], "absher": ["absher.sa", "moi.gov.sa"],
    "stcpay": ["stcpay.com.sa"], "snapchat": ["snapchat.com", "snap.com"], "whatsapp": ["whatsapp.com", "whatsapp.net"],
}
FREE_HOSTS = ("vercel.app", "netlify.app", "github.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "weebly.com",
              "wixsite.com", "blogspot.com", "000webhostapp.com", "herokuapp.com", "glitch.me", "repl.co", "godaddysites.com", "framer.app")
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rebrand.ly", "shorturl.at", "goo.gl", "ow.ly", "tiny.cc", "t.ly")
W = {  # code -> (weight, layer)
    "ip": (45, 1), "no_https": (15, 1), "at_sign": (30, 1), "punycode": (20, 1), "subdomains": (10, 1),
    "hyphens": (10, 1), "tld": (15, 1), "kw1": (10, 1), "kw2": (20, 1), "long": (10, 1),
    "brand": (35, 1), "entropy": (20, 2), "young": (30, 2), "gsb": (60, 3),
    "nodns": (50, 2), "private": (30, 2), "badcert": (40, 2), "newcert": (10, 2), "unreach": (10, 2),
    "redir": (15, 2), "extform": (25, 2), "brandtitle": (20, 2),
    "freehost": (15, 1), "shortener": (20, 1), "feed": (60, 3), "phishdb": (70, 3), "new90": (15, 2), "piracy": (35, 2),
}
MSG = {
    "ar": {
        "ip": "يستخدم عنوان IP مباشراً بدل اسم نطاق", "no_https": "الاتصال غير مشفر (HTTP)",
        "at_sign": "الرابط يحتوي @ لإخفاء الوجهة الحقيقية", "punycode": "نطاق Punycode (احتمال انتحال بحروف مشابهة)",
        "subdomains": "عدد كبير من النطاقات الفرعية", "hyphens": "عدد كبير من الشرطات في النطاق",
        "tld": "امتداد نطاق شائع في الحملات الخبيثة", "kw1": "كلمة حساسة في الرابط (تسجيل دخول/تحقق...)",
        "kw2": "عدة كلمات حساسة في الرابط (تسجيل دخول/تحقق...)", "long": "الرابط طويل بشكل غير معتاد",
        "brand": "ينتحل اسم علامة معروفة وليس نطاقها الرسمي", "entropy": "اسم النطاق عشوائي (احتمال DGA)",
        "young": "النطاق مسجل منذ أقل من 30 يوماً", "gsb": "مصنّف خبيثاً في Google Safe Browsing",
        "ok1": "لم تظهر مؤشرات مريبة في بنية الرابط", "ok2": "لم تظهر مؤشرات مريبة في اسم النطاق",
        "skip2": "فحص عمر النطاق غير مفعّل (ENABLE_WHOIS)", "skip3": "لم يتم فحص قوائم التهديد (تحتاج إنترنت أو GSB_API_KEY) - النتيجة ليست ضماناً",
        "ok3": "غير مدرج في قوائم التهديد التي فُحصت",
        "nodns": "النطاق غير موجود (لا يمكن حلّه في DNS) - موقع غير حقيقي", "private": "النطاق يشير إلى عنوان داخلي/خاص",
        "badcert": "شهادة SSL غير صالحة أو منتهية أو لا تطابق النطاق", "newcert": "شهادة SSL صادرة حديثاً (أقل من 7 أيام)",
        "unreach": "الموقع لا يستجيب أو يعيد خطأ", "redir": "يحوّل الزائر إلى نطاق مختلف تماماً",
        "extform": "صفحة تطلب كلمة مرور وترسل البيانات إلى نطاق آخر", "brandtitle": "عنوان الصفحة يذكر علامة معروفة وهذا ليس نطاقها",
        "ok_live": "النطاق موجود، والموقع يستجيب، ولا مشاكل في الشهادة أو المحتوى",
        "ml": "نموذج الذكاء الاصطناعي: نمط الرابط يشبه الروابط الخبيثة ({p}%)", "piracy": "الصفحة تروّج لبرامج/ألعاب مكسّرة (Crack/Repack) وهي من أكثر مصادر البرمجيات الخبيثة", "vt": "VirusTotal: صنّفه {n} من محركات الحماية كخبيث/مشبوه", "phishdb": "النطاق مدرج في قاعدة بيانات مواقع التصيّد النشطة (Phishing.Database)", "new90": "النطاق مسجّل منذ أقل من 90 يوماً", "freehost": "مستضاف على منصة مجانية تُستغل كثيراً في التصيّد", "shortener": "رابط مختصر يخفي الوجهة الحقيقية", "feed": "مدرج في قائمة تصيّد معروفة (OpenPhish)",
        "safe": "منخفض الخطورة", "susp": "مشبوه - تحذير", "mal": "عالي الخطورة - خبيث",
    },
    "en": {
        "ip": "Uses a raw IP address instead of a domain", "no_https": "Unencrypted connection (HTTP)",
        "at_sign": "URL contains @ to hide the real destination", "punycode": "Punycode domain (possible lookalike characters)",
        "subdomains": "Too many subdomains", "hyphens": "Too many hyphens in the domain",
        "tld": "TLD commonly abused in malicious campaigns", "kw1": "Sensitive keyword in URL (login/verify...)",
        "kw2": "Several sensitive keywords in URL (login/verify...)", "long": "Unusually long URL",
        "brand": "Impersonates a known brand but is not its official domain", "entropy": "Random-looking domain (possible DGA)",
        "young": "Domain registered less than 30 days ago", "gsb": "Flagged as malicious by Google Safe Browsing",
        "ok1": "No suspicious URL-structure indicators", "ok2": "No suspicious domain-name indicators",
        "skip2": "Domain-age check not enabled (ENABLE_WHOIS)", "skip3": "Threat feeds were not checked (needs Internet or GSB_API_KEY) - result is not a guarantee",
        "ok3": "Not listed in the threat feeds that were checked",
        "nodns": "Domain does not exist (DNS cannot resolve it) - not a real site", "private": "Domain points to an internal/private address",
        "badcert": "SSL certificate is invalid, expired, or does not match the domain", "newcert": "SSL certificate was issued very recently (< 7 days)",
        "unreach": "Site does not respond or returns an error", "redir": "Redirects the visitor to a completely different domain",
        "extform": "Page asks for a password and sends it to another domain", "brandtitle": "Page title names a known brand but this is not its domain",
        "ok_live": "Domain exists, site responds, and no certificate or content problems",
        "ml": "AI model: the URL pattern resembles malicious links ({p}%)", "piracy": "Page promotes cracked/pirated software (Crack/Repack), a top source of malware", "vt": "VirusTotal: flagged as malicious/suspicious by {n} security engines", "phishdb": "Domain is listed in the active phishing database (Phishing.Database)", "new90": "Domain registered less than 90 days ago", "freehost": "Hosted on a free platform often abused for phishing", "shortener": "Shortened link hides the real destination", "feed": "Listed in a known phishing feed (OpenPhish)",
        "safe": "LOW RISK", "susp": "SUSPICIOUS", "mal": "MALICIOUS / CRITICAL",
    },
}

class URLRequest(BaseModel):
    url: str = Field(..., min_length=5, max_length=2048)
    live: bool = True  # live DNS/SSL/content checks

    @field_validator("url")
    @classmethod
    def check(cls, v):
        v = v.strip()
        if not re.match(r"^https?://", v, re.I):
            raise ValueError("URL must start with http:// or https://")
        return v

def entropy(s: str) -> float:
    if not s:
        return 0.0
    return round(-sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s)), 2)

def registered_domain(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "co", "gov", "org", "net", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)", host, re.I))  # decimal/hex IP forms

def _rdap_age(domain: str):
    req = urllib.request.Request(f"https://rdap.org/domain/{domain}", headers={"Accept": "application/rdap+json", "User-Agent": "URL-Radar"})
    with urllib.request.urlopen(req, timeout=6) as r:
        data = json.load(r)
    for e in data.get("events", []):
        if e.get("eventAction") == "registration":
            d = datetime.fromisoformat(e["eventDate"].replace("Z", "+00:00"))
            if d.tzinfo is None: d = d.replace(tzinfo=timezone.utc)
            return (datetime.now(timezone.utc) - d).days
    return None

def domain_age_days(domain: str):
    """Domain age in days: RDAP (HTTPS) first, python-whois as a fallback. None if unknown."""
    try:
        age = _rdap_age(domain)
        if age is not None: return age
    except Exception as e:
        log.warning("rdap failed for %s: %s", domain, e)
    try:
        import whois
        d = whois.whois(domain).creation_date
        d = d[0] if isinstance(d, list) else d
        if d.tzinfo is None: d = d.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - d).days
    except Exception as e:
        log.warning("whois failed for %s: %s", domain, e)
        return None

# ---------- active phishing-domain database (refreshed every 6 hours in the background) ----------
PHISH_DB_URL = os.getenv("PHISH_DB_URL", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt")
_phish = {"set": None, "t": 0.0, "busy": False}

def _refresh_phish_db():
    if _phish["busy"]: return
    _phish["busy"] = True
    try:
        with urllib.request.urlopen(PHISH_DB_URL, timeout=60) as r:
            lines = r.read(40_000_000).decode("utf-8", "ignore").split()
        _phish["set"] = {l.strip().lower() for l in lines if l and not l.startswith("#")}
        _phish["t"] = time.time()
        log.info("phishing database loaded: %d domains", len(_phish["set"]))
    except Exception as e:
        log.warning("phishing database unavailable: %s", e)
    finally:
        _phish["busy"] = False

def vt_check(domain: str):
    """-> (malicious, suspicious) engine counts from VirusTotal, or None. Needs VT_API_KEY (free)."""
    try:
        req = urllib.request.Request(f"https://www.virustotal.com/api/v3/domains/{domain}", headers={"x-apikey": os.getenv("VT_API_KEY", "")})
        with urllib.request.urlopen(req, timeout=8) as r:
            st = json.load(r)["data"]["attributes"]["last_analysis_stats"]
        return int(st.get("malicious", 0)), int(st.get("suspicious", 0))
    except Exception as e:
        log.warning("virustotal failed: %s", e)
        return None

def in_phish_db(host: str):
    """True/False if the host (or a parent domain) is listed; None if the database is not loaded."""
    if _phish["set"] is None or time.time() - _phish["t"] > 21600:
        threading.Thread(target=_refresh_phish_db, daemon=True).start()
    if _phish["set"] is None:
        return None
    labels = host.split(".")
    return any(".".join(labels[i:]) in _phish["set"] for i in range(len(labels) - 1))

def safe_browsing(url: str):
    key = os.getenv("GSB_API_KEY")
    body = {"client": {"clientId": "url-radar", "clientVersion": "2.0"},
            "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                           "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                           "threatEntries": [{"url": url}]}}
    try:
        req = urllib.request.Request(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
            json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            return bool(json.load(r).get("matches"))
    except Exception as e:
        log.warning("GSB failed: %s", e)
        return None

class _Page(HTMLParser):
    def __init__(self):
        super().__init__(); self.title = ""; self._t = False; self.pw = False; self.actions = []
    def handle_starttag(self, tag, a):
        a = dict(a)
        if tag == "title": self._t = True
        if tag == "input" and (a.get("type") or "").lower() == "password": self.pw = True
        if tag == "form" and a.get("action"): self.actions.append(a["action"])
    def handle_endtag(self, tag):
        if tag == "title": self._t = False
    def handle_data(self, d):
        if self._t and len(self.title) < 200: self.title += d

def resolve_public(host):
    """-> (resolves, is_public). SSRF guard: never fetch private/internal addresses."""
    try:
        ips = {i[4][0] for i in socket.getaddrinfo(host, None)}
    except socket.gaierror:
        return False, False
    return True, all(ipaddress.ip_address(i).is_global for i in ips)

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
_opener = urllib.request.build_opener(_NoRedirect)

def fetch_page(url):
    """Follow up to 3 redirects manually, checking every hop. -> (status, body, final_url)"""
    for _ in range(4):
        h = urlparse(url).hostname or ""
        ok, public = resolve_public(h)
        if not (ok and public):
            return None, "", url
        try:
            r = _opener.open(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 URL-Radar"}), timeout=5)
            return r.status, r.read(200000).decode("utf-8", "ignore"), url
        except urllib.error.HTTPError as e:
            loc = e.headers.get("Location")
            if e.code in (301, 302, 303, 307, 308) and loc:
                url = urljoin(url, loc); continue
            return e.code, "", url
        except Exception:
            return None, "", url
    return None, "", url

def check_cert(host):
    """-> 'ok' | 'bad' | 'new' | 'none'"""
    try:
        with socket.create_connection((host, 443), timeout=5) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as t:
                cert = t.getpeercert()
        age = (time.time() - ssl.cert_time_to_seconds(cert["notBefore"])) / 86400
        return "new" if age < 7 else "ok"
    except ssl.SSLCertVerificationError:
        return "bad"
    except (OSError, ssl.SSLError):
        return "none"

PIRACY_STRONG = ("crack", "repack", "keygen", "nulled", "warez", "torrent", "mod apk", "cracked")
PIRACY_WEAK = ("free download", "full version", "activation key", "serial key", "patch", "pre-activated", "direct download", "free pc games")

def piracy_hit(title: str, body: str) -> bool:
    t = (title + " " + body[:150000]).lower()
    strong = sum(w in t for w in PIRACY_STRONG)
    weak = sum(w in t for w in PIRACY_WEAK)
    return strong >= 1 and strong + weak >= 3

def analyze_page(body, page_host, start_reg):
    hits = []
    pg = _Page()
    try: pg.feed(body)
    except Exception: return hits
    title = pg.title.lower()
    if piracy_hit(pg.title, body): hits.append("piracy")
    if pg.pw:
        for act in pg.actions:
            ah = (urlparse(urljoin("https://" + page_host, act)).hostname or "").lower()
            if ah and registered_domain(ah) != registered_domain(page_host):
                hits.append("extform"); break
    for brand, official in BRANDS.items():
        if brand in title and not any(page_host == o or page_host.endswith("." + o) for o in official):
            hits.append("brandtitle"); break
    return hits

def live_checks(url, host, scheme):
    hits, info = [], {"resolves": None, "http_status": None}
    ok, public = resolve_public(host)
    info["resolves"] = ok
    if not ok:
        return ["nodns"], info
    if not public:
        return ["private"], info
    if scheme == "https":
        c = check_cert(host)
        if c == "bad": hits.append("badcert")
        elif c == "new": hits.append("newcert")
    status, body, final = fetch_page(url)
    info["http_status"] = status
    if status is None or status >= 500 or status == 404:
        hits.append("unreach")
    fh = (urlparse(final).hostname or host).lower()
    if registered_domain(fh) != registered_domain(host):
        hits.append("redir")
    if body:
        hits += analyze_page(body, fh, registered_domain(host))
    return hits, info

_feed = {"t": 0.0, "urls": set()}

def in_openphish(url: str):
    """True/False if the URL is in the OpenPhish community feed; None if the feed is unavailable."""
    try:
        if time.time() - _feed["t"] > 3600 or not _feed["urls"]:
            with urllib.request.urlopen("https://openphish.com/feed.txt", timeout=5) as r:
                lines = r.read(5_000_000).decode("utf-8", "ignore").split()
            _feed["urls"] = {u.rstrip("/").lower() for u in lines if u.startswith("http")}
            _feed["t"] = time.time()
        return url.rstrip("/").lower() in _feed["urls"]
    except Exception as e:
        log.warning("openphish failed: %s", e)
        return None

# ---------- AI model (character n-gram logistic regression, trained in ml/train.py) ----------
_ML = None
TRUSTED_SUFFIX = (".gov.sa", ".edu.sa", ".gov", ".edu")
TRUSTED = {d for ds in BRANDS.values() for d in ds} | {"github.com", "wikipedia.org", "stackoverflow.com", "youtube.com", "linkedin.com",
           "twitter.com", "x.com", "whatsapp.com", "railway.app", "railway.com", "bpcs.edu.sa", "zoom.us", "adobe.com", "dropbox.com", "slack.com", "cloudflare.com",
           "openai.com", "anthropic.com", "claude.ai", "bbc.com", "nytimes.com", "mozilla.org", "python.org", "oracle.com", "ibm.com", "stc.com.sa", "mobily.com.sa", "zain.com"}

def _load_ml():
    global _ML
    if _ML is None:
        try:
            z = np.load(Path(__file__).parent / "model.npz")
            hv = HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2 ** 19, alternate_sign=False, norm="l2", binary=True)
            _ML = (hv, z["coef"].astype("float64"), float(z["intercept"]))
        except Exception as e:
            log.warning("ML model unavailable: %s", e)
            _ML = False
    return _ML or None

def ml_probability(url: str, host: str, reg: str):
    """Probability (0-1) that the URL pattern looks malicious, or None if unavailable / trusted domain."""
    m = _load_ml() if np is not None else None
    if not m or reg in TRUSTED or host.endswith(TRUSTED_SUFFIX):
        return None
    hv, coef, b = m
    s = re.sub(r"^[a-z]+://", "", url.strip().lower()); s = re.sub(r"^www\d*\.", "", s)[:300]
    z = float(hv.transform([s]).dot(coef)[0]) + b
    return 1 / (1 + math.exp(-z))

def analyze(url: str, lang: str, live: bool = True) -> Dict:
    m = MSG[lang]
    p = urlparse(url)
    host = (p.hostname or "").lower()
    if not host:
        raise ValueError("Invalid URL")
    hits: List[str] = []
    ip = is_ip(host)
    reg = registered_domain(host)
    label = reg.split(".")[0]
    full = url.lower()

    if ip: hits.append("ip")
    if p.scheme != "https": hits.append("no_https")
    if "@" in p.netloc: hits.append("at_sign")
    if "xn--" in host: hits.append("punycode")
    if not ip:
        if reg in FREE_HOSTS or host.endswith(FREE_HOSTS): hits.append("freehost")
        if reg in SHORTENERS: hits.append("shortener")
        if len(host.split(".")) - len(reg.split(".")) >= 3: hits.append("subdomains")
        if host.count("-") >= 3: hits.append("hyphens")
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS: hits.append("tld")
        for brand, official in BRANDS.items():
            if brand in host and not any(host == o or host.endswith("." + o) for o in official):
                hits.append("brand"); break
    kws = sum(k in full for k in KEYWORDS)
    if kws >= 2: hits.append("kw2")
    elif kws == 1: hits.append("kw1")
    if len(url) > 75: hits.append("long")
    ent = entropy(label)
    if not ip and len(label) >= 10 and ent > 3.4 and sum(c.isdigit() for c in label) >= 2:
        hits.append("entropy")

    unchecked2 = unchecked3 = False
    live_ran, info = False, {"resolves": None, "http_status": None}
    if live and not ip and os.getenv("LIVE_CHECKS", "1") == "1":
        lh, info = live_checks(url, host, p.scheme)
        hits += lh; live_ran = True
    if live and os.getenv("ENABLE_WHOIS", "1") == "1" and not ip:
        age = domain_age_days(reg)
        if age is None: unchecked2 = True
        elif age < 30: hits.append("young")
        elif age < 90: hits.append("new90")
    else:
        unchecked2 = True
    checked3 = False
    if os.getenv("GSB_API_KEY"):
        r = safe_browsing(url)
        if r: hits.append("gsb")
        if r is not None: checked3 = True
    if live and not ip:
        pdb = in_phish_db(host)
        if pdb: hits.append("phishdb")
        if pdb is not None: checked3 = True
    if live and os.getenv("OPENPHISH", "1") == "1":
        f = in_openphish(url)
        if f: hits.append("feed")
        if f is not None: checked3 = True
    vt_pts, vt_msg = 0, None
    if live and not ip and os.getenv("VT_API_KEY"):
        vt = vt_check(reg)
        if vt is not None:
            checked3 = True
            mal, sus = vt
            if mal >= 3: vt_pts, vt_msg = 50, m["vt"].format(n=mal + sus)
            elif mal >= 1: vt_pts, vt_msg = 25, m["vt"].format(n=mal + sus)
            elif sus >= 2: vt_pts, vt_msg = 15, m["vt"].format(n=sus)
    unchecked3 = not checked3

    ml_p = ml_probability(url, host, reg) if not ip else None
    ml_pts, ml_msg = 0, None
    bare = p.path in ("", "/") and not p.query          # a bare domain gives the model little to read: weaker, stricter signal
    if ml_p is not None and ml_p >= (0.9 if bare else 0.8):
        ml_pts = 25 if bare else round(20 + (ml_p - 0.8) * 125)   # bare: 25 points; otherwise 20 .. 45
        ml_msg = m["ml"].format(p=round(ml_p * 100))
    score = min(sum(W[h][0] for h in hits) + ml_pts + vt_pts, 100)
    status = m["safe"] if score < SUSPICIOUS else m["susp"] if score < MALICIOUS else m["mal"]
    layers = {1: [], 2: [], 3: []}
    for h in hits: layers[W[h][1]].append(m[h])
    if ml_msg: layers[2].append(ml_msg)
    if vt_msg: layers[3].append(vt_msg)
    if not layers[1]: layers[1].append(m["ok1"])
    if not layers[2]: layers[2].append(m["ok_live"] if live_ran else m["skip2"] if unchecked2 else m["ok2"])
    if not layers[3]: layers[3].append(m["skip3"] if unchecked3 else m["ok3"])
    return {"url": url, "status": status, "risk_score": score,
            "metrics": {"entropy": ent, "length": len(url), "has_ip": ip, "is_https": p.scheme == "https", "ml_probability": None if ml_p is None else round(ml_p, 3),
                        "resolves": info["resolves"], "http_status": info["http_status"]},
            "layers": {"l1": layers[1], "l2": layers[2], "l3": layers[3]},
            "reasons": [m[h] for h in hits] + ([ml_msg] if ml_msg else []) + ([vt_msg] if vt_msg else [])}

app = FastAPI(title="AI Malicious URL Radar API", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.post("/api/scan")
def scan(req: URLRequest, accept_language: str = Header(default="ar")):
    lang = "en" if "en" in accept_language.lower() else "ar"
    try:
        return analyze(req.url, lang, req.live)
    except ValueError as e:
        raise HTTPException(400, str(e))

BASE = Path(__file__).parent

@app.get("/", include_in_schema=False)
def home():
    return FileResponse(BASE / "index.html")

@app.get("/script.js", include_in_schema=False)
def js():
    return FileResponse(BASE / "script.js", media_type="application/javascript")

@app.get("/style.css", include_in_schema=False)
def css():
    return FileResponse(BASE / "style.css", media_type="text/css")

@app.on_event("startup")
def preload():
    threading.Thread(target=_refresh_phish_db, daemon=True).start()

@app.get("/api/health")
def health():
    return {"status": "healthy", "version": "2.2.0", "phishing_db_domains": len(_phish["set"] or []), "ai_model": bool(_load_ml()), "virustotal_key": bool(os.getenv("VT_API_KEY"))}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
