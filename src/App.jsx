import { useState, useCallback } from "react";
import "./App.css";

// ─── Risk Engine (Pure JS — No API) ───────────────────────────────────────────
const PHISHING_KEYWORDS = [
  "urgent","verify","suspend","account","click here","you won","prize",
  "otp","limited time","act now","confirm identity","bank","password",
  "login","update payment","unusual activity","locked","free gift",
  "congratulations","claim now","expires","immediate action","validate",
];
const SUSPICIOUS_TLDS = [".tk",".ml",".ga",".cf",".gq",".xyz",".top",".click"];
const BRAND_SPOOF = ["paypa1","g00gle","amaz0n","faceb00k","microsoft","netfl1x","app1e"];

function analyzeURL(url) {
  if (!url) return null;
  let score = 0; const flags = [];
  try { new URL(url.startsWith("http") ? url : "https://" + url); } catch { return { score: 90, verdict: "danger", flags: ["Invalid URL format"] }; }
  const u = url.toLowerCase();
  if (!u.startsWith("https://")) { score += 20; flags.push("No HTTPS — connection not encrypted"); }
  if (/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(u)) { score += 35; flags.push("IP address used instead of domain name"); }
  SUSPICIOUS_TLDS.forEach(t => { if (u.includes(t)) { score += 25; flags.push(`Suspicious domain extension: ${t}`); }});
  BRAND_SPOOF.forEach(b => { if (u.includes(b)) { score += 40; flags.push(`Brand name spoofing detected: "${b}"`); }});
  if ((u.match(/\./g) || []).length > 3) { score += 15; flags.push("Excessive subdomains — common phishing tactic"); }
  if (u.length > 100) { score += 10; flags.push("Unusually long URL"); }
  if (/-/.test(u.split("/")[2])) { score += 10; flags.push("Hyphens in domain — often used in fake sites"); }
  PHISHING_KEYWORDS.forEach(k => { if (u.includes(k)) { score += 15; flags.push(`Phishing keyword in URL: "${k}"`); }});
  score = Math.min(score, 100);
  return { score, verdict: score >= 60 ? "danger" : score >= 30 ? "suspicious" : "safe", flags };
}

function analyzeText(text) {
  if (!text) return null;
  const t = text.toLowerCase(); let score = 0; const flags = [];
  const found = PHISHING_KEYWORDS.filter(k => t.includes(k));
  if (found.length > 0) { score += found.length * 12; flags.push(`Phishing keywords: ${found.slice(0,4).join(", ")}`); }
  if (/rs\.?\s*\d+|₹\s*\d+/i.test(t) && /click|link|transfer/i.test(t)) { score += 25; flags.push("Financial transaction + link — common scam pattern"); }
  if (/\d{4,6}/.test(t) && /otp|code|pin/i.test(t)) { score += 30; flags.push("OTP/PIN mentioned — never share this"); }
  if (/http[s]?:\/\/\S+/.test(t)) { score += 15; flags.push("URL embedded in message"); }
  if (/!!!|!!!!/g.test(t) || t.split("!").length > 4) { score += 10; flags.push("Excessive exclamation marks — urgency manipulation"); }
  if (/won|winner|selected|lucky|chosen/i.test(t)) { score += 20; flags.push("Lottery/prize language detected"); }
  score = Math.min(score, 100);
  return { score, verdict: score >= 60 ? "danger" : score >= 25 ? "suspicious" : "safe", flags };
}

// ─── AI Explainer ─────────────────────────────────────────────────────────────
let lastAICall = 0;
const aiCache = {};

async function getAIExplanation(content, type, apiKey) {
  const cacheKey = content.slice(0, 50);
  if (aiCache[cacheKey]) return aiCache[cacheKey];
  const now = Date.now();
  if (now - lastAICall < 5000) throw new Error("COOLDOWN");
  lastAICall = now;
  const prompt = `You are a cybersecurity assistant. In 2-3 short plain sentences, explain why this ${type} is risky and what the user should do. Be direct, calm, no jargon.\n\n${type === "URL" ? "URL: " : "Message: "}${content.slice(0, 300)}`;
  const res = await fetch(
  "https://api.groq.com/openai/v1/chat/completions",
  {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Bearer ${apiKey}`
    },
    body: JSON.stringify({
      model: "llama-3.1-8b-instant",
      messages: [{ role: "user", content: prompt }],
      max_tokens: 200,
      temperature: 0.2
    })
  }
);
const data = await res.json();
const result = data.choices?.[0]?.message?.content || "Could not generate explanation.";
  aiCache[cacheKey] = result;
  return result;
}

// ─── Components ───────────────────────────────────────────────────────────────
const VerdictBadge = ({ verdict }) => (
  <span className={`badge badge-${verdict}`}>
    {verdict === "safe" ? "● SAFE" : verdict === "suspicious" ? "◐ SUSPICIOUS" : "■ DANGER"}
  </span>
);

const ScoreBar = ({ score, verdict }) => (
  <div className="score-bar-wrap">
    <div className="score-bar-track">
      <div className={`score-bar-fill fill-${verdict}`} style={{ width: `${score}%` }} />
    </div>
    <span className="score-num">{score}/100</span>
  </div>
);

const ResultCard = ({ result, input, type, apiKey }) => {
  const [aiText, setAiText] = useState("");
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState("");

  const handleAI = async () => {
    if (!apiKey) { setAiError("Add your Gemini API key in .env file"); return; }
    setAiLoading(true); setAiError("");
    try {
      const text = await getAIExplanation(input, type, apiKey);
      setAiText(text);
    } catch (e) {
      if (e.message === "COOLDOWN") setAiError("Wait 5 seconds before next AI request");
      else if (e.message === "429") setAiError("Rate limit hit — wait a moment");
      else setAiError("AI unavailable — analysis still shown above");
    }
    setAiLoading(false);
  };

  return (
    <div className={`result-card result-${result.verdict}`}>
      <div className="result-top">
        <VerdictBadge verdict={result.verdict} />
        <ScoreBar score={result.score} verdict={result.verdict} />
      </div>
      {result.flags.length > 0 && (
        <ul className="flags-list">
          {result.flags.map((f, i) => <li key={i}><span className="flag-dot" />  {f}</li>)}
        </ul>
      )}
      {result.verdict !== "safe" && (
        <div className="ai-section">
          {!aiText && (
            <button className="ai-btn" onClick={handleAI} disabled={aiLoading}>
              {aiLoading ? <><span className="spin" /> Analyzing...</> : "🤖 AI Explain This"}
            </button>
          )}
          {aiError && <p className="ai-error">{aiError}</p>}
          {aiText && <div className="ai-response"><span className="ai-label">AI Analysis</span><p>{aiText}</p></div>}
        </div>
      )}
    </div>
  );
};

// ─── Main App ─────────────────────────────────────────────────────────────────
const TABS = ["URL Checker", "Message Scanner", "Privacy Policy"];
const DEMO_URL = "http://paypa1-verify-account.tk/login?ref=urgent&user=victim";
const DEMO_MSG = "URGENT! Your bank account has been suspended. Click here immediately to verify your OTP and avoid permanent lock: http://bit.ly/3xFakeLink. Act NOW!!!";
const DEMO_POLICY = `We collect your precise GPS location continuously. We share your data with 200+ advertising partners. We retain all data indefinitely even after account deletion. We may sell your non-anonymized data to third parties. We access your microphone and camera at all times.`;

export default function App() {
  const [tab, setTab] = useState(0);
  const [urlInput, setUrlInput] = useState("");
  const [msgInput, setMsgInput] = useState("");
  const [policyInput, setPolicyInput] = useState("");
  const [urlResult, setUrlResult] = useState(null);
  const [msgResult, setMsgResult] = useState(null);
  const [policyResult, setPolicyResult] = useState(null);
  const apiKey = import.meta.env.VITE_GEMINI_KEY || "";

  const checkURL = useCallback(() => setUrlResult(analyzeURL(urlInput)), [urlInput]);
  const checkMsg = useCallback(() => setMsgResult(analyzeText(msgInput)), [msgInput]);
  const checkPolicy = useCallback(() => setPolicyResult(analyzeText(policyInput)), [policyInput]);

  const loadDemo = () => {
    if (tab === 0) { setUrlInput(DEMO_URL); setUrlResult(null); }
    if (tab === 1) { setMsgInput(DEMO_MSG); setMsgResult(null); }
    if (tab === 2) { setPolicyInput(DEMO_POLICY); setPolicyResult(null); }
  };

  return (
    <div className="app">
      <div className="scanline" />
      <header className="header">
        <div className="logo-block">
          <div className="logo-icon">⛨</div>
          <div>
            <h1 className="logo-text">CyberShield<span className="logo-ai">AI</span></h1>
            <p className="logo-sub">Ambient Security Layer · Powered by groq</p>
          </div>
        </div>
        <div className="header-stats">
          <div className="stat"><span>NON-INTRUSIVE</span></div>
          <div className="stat"><span>AI-ASSISTED</span></div>
          <div className="stat"><span>REAL-TIME</span></div>
        </div>
      </header>

      <nav className="tabs">
        {TABS.map((t, i) => (
          <button key={i} className={`tab-btn ${tab === i ? "tab-active" : ""}`} onClick={() => { setTab(i); setUrlResult(null); setMsgResult(null); setPolicyResult(null); }}>
            <span className="tab-num">0{i + 1}</span> {t}
          </button>
        ))}
        <button className="demo-btn" onClick={loadDemo}>Load Demo</button>
      </nav>

      <main className="main">
        {tab === 0 && (
          <section className="section">
            <div className="section-label">URL RISK CHECKER</div>
            <p className="section-desc">Paste any URL — phishing links, suspicious domains, or shortened URLs. No API needed.</p>
            <div className="input-row">
              <input className="input" value={urlInput} onChange={e => setUrlInput(e.target.value)} placeholder="https://suspicious-site.com/verify" onKeyDown={e => e.key === "Enter" && checkURL()} />
              <button className="scan-btn" onClick={checkURL}>SCAN</button>
            </div>
            {urlResult && <ResultCard result={urlResult} input={urlInput} type="URL" apiKey={apiKey} />}
          </section>
        )}

        {tab === 1 && (
          <section className="section">
            <div className="section-label">MESSAGE SCANNER</div>
            <p className="section-desc">Paste any SMS, WhatsApp message, or email. Detects phishing, scam, and social engineering patterns.</p>
            <textarea className="textarea" value={msgInput} onChange={e => setMsgInput(e.target.value)} placeholder="Paste suspicious message here..." rows={5} />
            <button className="scan-btn full" onClick={checkMsg}>SCAN MESSAGE</button>
            {msgResult && <ResultCard result={msgResult} input={msgInput} type="message" apiKey={apiKey} />}
          </section>
        )}

        {tab === 2 && (
          <section className="section">
            <div className="section-label">PRIVACY POLICY ANALYZER</div>
            <p className="section-desc">Paste any privacy policy. Detects data collection red flags, suspicious clauses, and risky sharing practices.</p>
            <textarea className="textarea" value={policyInput} onChange={e => setPolicyInput(e.target.value)} placeholder="Paste privacy policy text here..." rows={7} />
            <button className="scan-btn full" onClick={checkPolicy}>ANALYZE POLICY</button>
            {policyResult && <ResultCard result={policyResult} input={policyInput} type="privacy policy" apiKey={apiKey} />}
          </section>
        )}
      </main>

      <footer className="footer">
        <span>CyberShield AI 2026</span>
        <span>Built with React + groq </span>
      </footer>
    </div>
  );
}
