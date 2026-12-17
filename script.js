const API_BASE = location.protocol === "file:" ? "http://localhost:8000" : ""; // على الاستضافة: نفس الدومين

let currentLang = "ar";

const i18n = {
    ar: {
        langBtn: "English",
        title: "فحص باستخدام الذكاء الاصطناعي لكشف الروابط الخبيثة",
        subtitle: "تحليل هيكلي، سلوكي واستخباراتي للروابط عبر نماذج الفحص العميق في الوقت الفعلي",
        placeholder: "أدخل الرابط للفحص (مثال: http://192.168.1.1/login.php)...",
        scanBtn: "بدء الفحص",
        presetLabel: "روابط سريعة:",
        riskTitle: "مقياس التهديد الإجمالي",
        metricsTitle: "الخصائص اللفظية والهندسية",
        metricEntropy: "عشوائية الرموز (Entropy):",
        metricLen: "طول الرابط:",
        metricIp: "عنوان IP مباشر:",
        metricSsl: "بروتوكول التشفير:",
        l1Title: "تحليل بنية الرابط (Lexical)",
        l2Title: "سلوك النطاق (Domain Intel)",
        l3Title: "مطابقة المصادر الخارجية",
        safeBadge: "آمن وموثوق",
        suspBadge: "مشبوه - تحذير",
        malBadge: "عالي الخطورة - خبيث",
        yes: "نعم", no: "لا",
        r_entropy_high: "عشوائية عالية بالنطاق (احتمال توليد آلي DGA)",
        r_entropy_low: "توزيع الحروف طبيعي ومقروء",
        r_ip_found: "استخدام عنوان IP صريح لتجاوز سجلات الـ DNS",
        r_no_ip: "اسم نطاق اسمي معتمد (FQDN)",
        r_no_ssl: "الاتصال غير مشفر (HTTP) ومعرض لاعتراض البيانات",
        r_ssl: "شهادة SSL سارية وبروتوكول HTTPS مفعل",
        r_domain_age_low: "تم تسجيل النطاق مؤخراً (< 48 ساعة)",
        r_domain_age_ok: "النطاق يمتلك تاريخ تسجيل قديم وموثوق",
        r_intel_flag: "رابط مطابق لقواعد بيانات التصيد الاحتيالي (PhishTank/VT)",
        r_intel_clean: "لا توجد تقارير خبيثة سابقة حول هذا النطاق"
    },
    en: {
        langBtn: "العربية",
        title: "AI Malicious URL Radar Scanner",
        subtitle: "Real-time lexical, behavioral, and threat intelligence deep scan powered by AI",
        placeholder: "Enter URL to scan (e.g. http://192.168.1.1/login.php)...",
        scanBtn: "Execute Scan",
        presetLabel: "Quick Presets:",
        riskTitle: "Overall Threat Radar",
        metricsTitle: "Lexical & Engineered Metrics",
        metricEntropy: "Shannon Entropy:",
        metricLen: "URL Length:",
        metricIp: "Direct IP Used:",
        metricSsl: "Encryption Protocol:",
        l1Title: "Lexical & Structure Analysis",
        l2Title: "Domain Intelligence",
        l3Title: "External Threat Feeds",
        safeBadge: "CLEAN / SAFE",
        suspBadge: "SUSPICIOUS",
        malBadge: "MALICIOUS / CRITICAL",
        yes: "Yes", no: "No",
        r_entropy_high: "High character entropy detected (DGA generated indicator)",
        r_entropy_low: "Normal & human-readable character distribution",
        r_ip_found: "Explicit IP address used to bypass DNS validation",
        r_no_ip: "Legitimate FQDN host structure",
        r_no_ssl: "Unencrypted traffic (Plain HTTP) vulnerable to MITM attacks",
        r_ssl: "Valid SSL/TLS certificate with HTTPS protocol",
        r_domain_age_low: "Domain registered recently (< 48 hours ago)",
        r_domain_age_ok: "Domain has an established registration history",
        r_intel_flag: "Direct match found in blacklist intelligence feeds",
        r_intel_clean: "No threat records reported by global security feeds"
    }
};

function toggleLanguage() {
    currentLang = currentLang === "ar" ? "en" : "ar";
    document.documentElement.lang = currentLang;
    document.documentElement.dir = currentLang === "ar" ? "rtl" : "ltr";
    
    const t = i18n[currentLang];
    document.getElementById("lang-label").innerText = t.langBtn;
    document.getElementById("hero-title").innerText = t.title;
    document.getElementById("hero-subtitle").innerText = t.subtitle;
    document.getElementById("url-input").placeholder = t.placeholder;
    document.getElementById("scan-btn-text").innerText = t.scanBtn;
    document.getElementById("preset-label").innerText = t.presetLabel;
    document.getElementById("risk-score-title").innerText = t.riskTitle;
    document.getElementById("metrics-title").innerText = t.metricsTitle;
    document.getElementById("metric-entropy-lbl").innerText = t.metricEntropy;
    document.getElementById("metric-len-lbl").innerText = t.metricLen;
    document.getElementById("metric-ip-lbl").innerText = t.metricIp;
    document.getElementById("metric-ssl-lbl").innerText = t.metricSsl;
    document.getElementById("l1-title").innerText = t.l1Title;
    document.getElementById("l2-title").innerText = t.l2Title;
    document.getElementById("l3-title").innerText = t.l3Title;

    const inputVal = document.getElementById("url-input").value;
    if (inputVal) analyzeURL();
}

function setPreset(url) {
    document.getElementById("url-input").value = url;
    analyzeURL();
}

const errMsg = {
    ar: "تعذّر الاتصال بخادم الفحص. شغّل: python api.py",
    en: "Cannot reach the scan server. Run: python api.py"
};

function fillList(id, items) {
    const ul = document.getElementById(id);
    ul.replaceChildren(...items.map(text => {
        const li = document.createElement("li");
        li.textContent = text; // textContent يمنع حقن HTML
        return li;
    }));
}

async function analyzeURL() {
    const url = document.getElementById("url-input").value.trim();
    if (!url) return;
    document.getElementById("results-panel").classList.remove("hidden");

    let data;
    try {
        const res = await fetch(`${API_BASE}/api/scan`, {
            method: "POST",
            headers: { "Content-Type": "application/json", "Accept-Language": currentLang },
            body: JSON.stringify({ url })
        });
        if (!res.ok) throw new Error((await res.json()).detail || res.status);
        data = await res.json();
    } catch (e) {
        fillList("l1-reasons", [errMsg[currentLang] + " (" + e.message + ")"]);
        fillList("l2-reasons", []);
        fillList("l3-reasons", []);
        return;
    }

    const t = i18n[currentLang], m = data.metrics, score = data.risk_score;
    document.getElementById("val-entropy").innerText = m.entropy;
    document.getElementById("val-len").innerText = m.length;
    document.getElementById("val-ip").innerText = m.has_ip ? t.yes : t.no;
    document.getElementById("val-ssl").innerText = m.is_https ? "HTTPS (Encrypted)" : "HTTP (Unencrypted)";

    const fill = document.getElementById("risk-fill");
    const badge = document.getElementById("risk-badge");
    fill.style.height = `${score}%`;
    document.getElementById("risk-percentage").innerText = `${score}%`;
    badge.innerText = data.status;

    const level = score < 30 ? ["green", "34, 197, 94"] : score < 60 ? ["orange", "245, 158, 11"] : ["red", "239, 68, 68"];
    fill.style.backgroundColor = `var(--neon-${level[0]})`;
    badge.style.backgroundColor = `rgba(${level[1]}, 0.2)`;
    badge.style.color = `var(--neon-${level[0]})`;

    fillList("l1-reasons", data.layers.l1);
    fillList("l2-reasons", data.layers.l2);
    fillList("l3-reasons", data.layers.l3);
}
