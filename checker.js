// كاشف الروابط المشبوهة: يحلل نص الرابط فقط ولا يفتحه ولا يرسله لأي مكان
const TEXT = {
  ar: {
    title: "كاشف الروابط المشبوهة", intro: "الصق الرابط لنبحث فيه عن علامات التصيّد دون فتحه.",
    label: "الرابط", check: "افحص الرابط", rights: "جميع الحقوق محفوظة", other: "English",
    note: "هذه أداة تعليمية تفحص شكل الرابط فقط. عدم ظهور علامات لا يعني أن الرابط آمن.",
    empty: "اكتب رابطاً أولاً.", invalid: "هذا لا يبدو رابطاً صحيحاً.", domain: "الموقع الذي سيفتحه الرابط:",
    low: "لم تظهر علامات واضحة", mid: "انتبه: توجد علامة أو أكثر", high: "مشبوه: لا تفتحه قبل التأكد",
    http: "الاتصال غير مشفّر (http).", at: "يحتوي على @ قبل اسم الموقع، وهذا يخفي الوجهة الحقيقية.",
    ip: "يستخدم عنوان IP بدل اسم موقع.", puny: "اسم الموقع يحتوي على حروف قد تقلّد حروفاً أخرى.",
    short: "رابط مختصر يخفي الوجهة.", subs: "أجزاء فرعية كثيرة في اسم الموقع.", dash: "شرطات كثيرة في اسم الموقع.",
    tld: "امتداد يكثر استخدامه في الروابط المسيئة.", words: "كلمات تُستخدم كثيراً في التصيّد (دخول، تحقق، جائزة...).",
    long: "الرابط طويل جداً.", port: "يستخدم منفذاً غير معتاد.", scheme: "نوع الرابط ليس صفحة ويب عادية."
  },
  en: {
    title: "Suspicious Link Checker", intro: "Paste a link to look for phishing signs without opening it.",
    label: "Link", check: "Check link", rights: "All rights reserved", other: "العربية",
    note: "An educational tool that only inspects how a link is written. No warning signs does not mean a link is safe.",
    empty: "Enter a link first.", invalid: "This does not look like a valid link.", domain: "This link opens:",
    low: "No obvious warning signs", mid: "Caution: warning sign found", high: "Suspicious: verify before opening",
    http: "The connection is not encrypted (http).", at: "It has an @ before the site name, which hides the real destination.",
    ip: "It uses an IP address instead of a site name.", puny: "The site name has characters that can imitate other letters.",
    short: "A shortened link hides the destination.", subs: "Many subdomains in the site name.", dash: "Many hyphens in the site name.",
    tld: "An ending often seen in abusive links.", words: "Words common in phishing (login, verify, prize...).",
    long: "The link is very long.", port: "It uses an unusual port.", scheme: "This is not a normal web page link."
  }
};

function analyse(input) {
  const raw = input.trim();
  if (!raw) return { error: "empty" };
  const scheme = raw.match(/^([a-z][a-z0-9+.-]*):(?!\d)(?![^\/?#]*@[^\/?#]*\.)/i) || raw.match(/^(mailto):/i);
  if (scheme && !/^https?$/i.test(scheme[1])) return { flags: ["scheme"], score: 3, host: "" };
  let url;
  try { url = new URL(scheme ? raw : "https://" + raw); } catch (e) { return { error: "invalid" }; }
  const host = url.hostname.replace(/\.$/, "");
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
  if (!isIp && !host.includes(".")) return { error: "invalid" };
  const flags = [];
  let score = 0;
  function add(name, points) { flags.push(name); score += points; }
  if (url.protocol === "http:") add("http", 1);
  if (url.username || url.password) add("at", 3);
  if (isIp) add("ip", 3);
  if (host.split(".").some(p => p.startsWith("xn--"))) add("puny", 3);
  if (["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly", "rb.gy"].includes(host)) add("short", 2);
  if (!isIp && host.replace(/^www\./, "").split(".").length > 3) add("subs", 1);
  if ((host.replace(/(^|\.)xn--/g, "$1").match(/-/g) || []).length >= 3) add("dash", 1);
  if (/\.(zip|mov|tk|ml|ga|cf|gq|top|xyz|click)$/i.test(host)) add("tld", 2);
  if (/(login|signin|verify|secure|account|update|password|bonus|prize|free|gift)/i.test(host + url.pathname)) add("words", 1);
  if (raw.length > 100) add("long", 1);
  if (url.port) add("port", 1);
  return { flags, score, host };
}

if (typeof document !== "undefined") {
  let lang = "ar", last = null;
  const result = document.getElementById("result");
  function element(tag, text, cls) {
    const el = document.createElement(tag);
    el.textContent = text;
    if (cls) el.className = cls;
    return el;
  }
  function show() {
    result.textContent = "";
    if (last === null) return;
    const t = TEXT[lang];
    if (last.error) { result.append(element("div", t[last.error], "verdict mid")); return; }
    const level = last.score >= 3 ? "high" : last.score >= 1 ? "mid" : "low";
    result.append(element("div", t[level], "verdict " + level));
    if (last.host) {
      const p = element("p", t.domain + " ");
      p.append(element("bdi", last.host, "host"));
      result.append(p);
    }
    const list = document.createElement("ul");
    last.flags.forEach(f => list.append(element("li", t[f])));
    result.append(list);
  }
  function apply() {
    document.documentElement.lang = lang;
    document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    document.querySelectorAll("[data-t]").forEach(el => el.textContent = TEXT[lang][el.dataset.t]);
    document.getElementById("lang").textContent = TEXT[lang].other;
    show();
  }
  document.getElementById("lang").addEventListener("click", () => { lang = lang === "ar" ? "en" : "ar"; apply(); });
  document.getElementById("form").addEventListener("submit", e => {
    e.preventDefault();
    last = analyse(document.getElementById("url").value);
    show();
  });
  apply();
}
if (typeof module !== "undefined") module.exports = { analyse };
