"use client";

import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "./context/AuthContext";
import Logo from "@/components/Logo";
import { 
  ShieldAlert, ShieldCheck, Terminal, Cpu, Database, Eye, BarChart3, HelpCircle, 
  Mail, Phone, MapPin, ChevronDown, CheckCircle2, PlayCircle,
  Activity, Radio, Compass, RefreshCcw
} from "lucide-react";

// Native inline SVG Brand Icons (immune to lucide version updates)
const Github = (props: React.SVGProps<SVGSVGElement>) => (
  <svg
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    {...props}
  >
    <path d="M15 22v-4a4.8 4.8 0 0 0-1-3.5c3 0 6-2 6-5.5.08-1.25-.27-2.48-1-3.5.28-1.15.28-2.35 0-3.5 0 0-1 0-3 1.5-2.64-.5-5.36-.5-8 0C6 2 5 2 5 2c-.3 1.15-.3 2.35 0 3.5A5.403 5.403 0 0 0 4 9c0 3.5 3 5.5 6 5.5-.39.49-.68 1.05-.85 1.65-.17.6-.22 1.23-.15 1.85v4" />
    <path d="M9 18c-4.51 2-5-2-7-2" />
  </svg>
);

const Linkedin = (props: React.SVGProps<SVGSVGElement>) => (
  <svg
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2"
    strokeLinecap="round"
    strokeLinejoin="round"
    {...props}
  >
    <path d="M16 8a6 6 0 0 1 6 6v7h-4v-7a2 2 0 0 0-2-2 2 2 0 0 0-2 2v7h-4v-7a6 6 0 0 1 6-6z" />
    <rect x="2" y="9" width="4" height="12" />
    <circle cx="4" cy="4" r="2" />
  </svg>
);

export default function LandingPage() {
  const { user, token } = useAuth();
  const navigate = useNavigate();
  const [activeFaq, setActiveFaq] = useState<number | null>(null);
  
  // Contact Form State
  const [contactName, setContactName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [contactMessage, setContactMessage] = useState("");
  const [contactSuccess, setContactSuccess] = useState(false);

  const faqs = [
    {
      q: "How does Sentinel AI classify threats?",
      a: "Sentinel AI combines Scikit-learn Logistic Regression and Naive Bayes classifiers with structural features extraction. By examining URL characteristics and email linguistic styles in real-time, the platform assigns accurate danger probabilities."
    },
    {
      q: "What is Explainable AI (XAI)?",
      a: "Standard AI blocks threats silently. Sentinel AI explains exactly WHY a target is malicious. It extracts feature weights and model coefficients, explaining factors like multi-subdomain dot counts, hidden '@' symbols, or high-pressure financial phrasing."
    },
    {
      q: "Can I manage automated mitigation playbooks?",
      a: "Yes. For every medium-to-critical risk scanned, Sentinel AI automatically creates an interactive resolution playbook. Operators are guided through blocking DNS routes, quarantining email segments, or enforcing credentials reset."
    },
    {
      q: "Does this platform support role-based user separation?",
      a: "Yes, it implements JWT-based Role-Based Access Control (RBAC). Super Admins control settings and retrain classifiers; Admins inspect reports, logs, and user credentials; standard Users scan files/emails and audit histories."
    }
  ];

  const handleContactSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (contactName && contactEmail && contactMessage) {
      setContactSuccess(true);
      setContactName("");
      setContactEmail("");
      setContactMessage("");
      setTimeout(() => setContactSuccess(false), 5000);
    }
  };

  const toggleFaq = (index: number) => {
    setActiveFaq(activeFaq === index ? null : index);
  };

  return (
    <div className="relative min-h-screen bg-[#020617] text-slate-100 selection:bg-cyan-500 selection:text-slate-900 cyber-grid">
      {/* Background Glow Decorations */}
      <div className="absolute top-[-10%] left-[-10%] w-[50%] h-[50%] rounded-full bg-blue-500/5 blur-[120px] pointer-events-none" />
      <div className="absolute bottom-[-10%] right-[-10%] w-[50%] h-[50%] rounded-full bg-cyan-500/5 blur-[120px] pointer-events-none" />

      {/* Sticky Header Nav */}
      <header className="sticky top-0 z-50 w-full border-b border-[#334155]/60 bg-[#020617]/70 backdrop-blur-md">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between">
          <Logo />
          
          {/* Main Links */}
          <nav className="hidden md:flex items-center gap-8 text-sm font-medium text-slate-400">
            <a href="#features" className="hover:text-cyan-400 transition-colors">Features</a>
            <a href="#how-it-works" className="hover:text-cyan-400 transition-colors">How It Works</a>
            <a href="#xai" className="hover:text-cyan-400 transition-colors">Explainable AI</a>
            <a href="#about" className="hover:text-cyan-400 transition-colors">About</a>
            <a href="#faq" className="hover:text-cyan-400 transition-colors">FAQ</a>
            <a href="#contact" className="hover:text-cyan-400 transition-colors">Contact</a>
          </nav>

          {/* Action Buttons */}
          <div className="flex items-center gap-4">
            {token ? (
              <button 
                onClick={() => navigate("/dashboard")}
                className="px-4 h-9 flex items-center rounded-lg bg-blue-600 hover:bg-blue-500 text-sm font-semibold transition-colors duration-200 cursor-pointer shadow-[0_0_15px_rgba(59,130,246,0.3)]"
              >
                Go to Dashboard
              </button>
            ) : (
              <>
                <Link to="/login" className="text-sm font-medium text-slate-400 hover:text-cyan-400 transition-colors">
                  Sign In
                </Link>
                <button 
                  onClick={() => navigate("/login?tab=register")}
                  className="px-4 h-9 flex items-center rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-sm font-semibold transition-colors duration-200 cursor-pointer shadow-[0_0_15px_rgba(6,182,212,0.3)]"
                >
                  Start Free
                </button>
              </>
            )}
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section className="relative mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 pt-20 pb-24 text-center">
        {/* Banner Announcement */}
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-blue-500/30 bg-blue-500/10 text-xs text-blue-400 mb-8 font-semibold tracking-wide">
          <Radio className="w-3.5 h-3.5 animate-pulse text-cyan-400" />
          National AI Innovation Competition Entry
        </div>
        
        <h1 className="text-4xl sm:text-5xl md:text-6xl font-extrabold tracking-tight text-white mb-6">
          AI-Powered Cybersecurity <br className="hidden sm:inline" />
          <span className="bg-gradient-to-r from-blue-500 via-cyan-400 to-emerald-400 bg-clip-text text-transparent glow-text-cyan">
            Threat Detection & Response
          </span>
        </h1>
        
        <p className="mx-auto max-w-2xl text-lg sm:text-xl text-slate-400 mb-10 leading-relaxed">
          Protect critical digital infrastructure using Artificial Intelligence with phishing detection, anomaly detection, explainable AI, and guided response playbooks.
        </p>

        {/* Hero Actions */}
        <div className="flex flex-wrap items-center justify-center gap-4">
          <button 
            onClick={() => navigate(token ? "/dashboard" : "/login")}
            className="h-12 px-8 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold text-white transition-all cursor-pointer shadow-[0_0_20px_rgba(59,130,246,0.4)] flex items-center gap-2"
          >
            <ShieldAlert className="w-5 h-5 text-cyan-400" />
            Start Scanning
          </button>
          
          <a 
            href="#features" 
            className="h-12 px-8 rounded-lg bg-[#1E293B] hover:bg-[#334155] border border-slate-700/60 font-semibold text-slate-300 transition-colors flex items-center justify-center"
          >
            Learn More
          </a>
          
          <button 
            onClick={() => alert("Watch Demo: Simulating sandboxed phishing evaluation logs...")}
            className="h-12 px-6 rounded-lg bg-slate-900/60 hover:bg-slate-900 border border-slate-800 text-slate-400 hover:text-white transition-colors flex items-center gap-2"
          >
            <PlayCircle className="w-5 h-5 text-emerald-400" />
            Watch Demo
          </button>
        </div>

        {/* Dashboard Visual Mockup */}
        <div className="mt-16 relative rounded-xl border border-slate-800 bg-[#0f172a]/60 p-4 shadow-2xl glass-panel max-w-5xl mx-auto pulse-glow">
          <div className="flex items-center gap-2 border-b border-slate-800 pb-3 mb-4">
            <div className="w-3 h-3 rounded-full bg-red-500/80" />
            <div className="w-3 h-3 rounded-full bg-yellow-500/80" />
            <div className="w-3 h-3 rounded-full bg-green-500/80" />
            <span className="text-xs text-slate-500 ml-2 font-mono">console.sentinelai.org // threat_monitor</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-left">
            <div className="p-4 rounded-lg bg-[#020617]/80 border border-slate-800/80">
              <div className="flex justify-between items-center mb-2">
                <span className="text-xs text-slate-500 uppercase tracking-wider font-semibold">Phishing Website Detection</span>
                <span className="px-2 py-0.5 rounded text-[10px] bg-red-500/10 text-red-400 font-bold border border-red-500/25">94.2% ACC</span>
              </div>
              <p className="text-sm font-mono text-cyan-400 truncate">paypal-security-update.com/login</p>
              <div className="flex items-center gap-2 mt-2">
                <span className="text-xs font-semibold text-red-500">CRITICAL RISK // 89% Threat Score</span>
              </div>
            </div>
            <div className="p-4 rounded-lg bg-[#020617]/80 border border-slate-800/80">
              <div className="flex justify-between items-center mb-2">
                <span className="text-xs text-slate-500 uppercase tracking-wider font-semibold">Email Body Phishing</span>
                <span className="px-2 py-0.5 rounded text-[10px] bg-blue-500/10 text-blue-400 font-bold border border-blue-500/25">96.5% ACC</span>
              </div>
              <p className="text-sm font-mono text-slate-300 truncate">Subject: Urgent billing error reset pass...</p>
              <div className="flex items-center gap-2 mt-2">
                <span className="text-xs font-semibold text-yellow-500">MEDIUM RISK // 58% Threat Score</span>
              </div>
            </div>
            <div className="p-4 rounded-lg bg-[#020617]/80 border border-slate-800/80">
              <div className="flex justify-between items-center mb-2">
                <span className="text-xs text-slate-500 uppercase tracking-wider font-semibold">AI Explanations (XAI)</span>
                <span className="px-2 py-0.5 rounded text-[10px] bg-emerald-500/10 text-emerald-400 font-bold border border-emerald-500/25">Active</span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed font-mono">
                Flagged for: Suspicious keyword match, dot count &gt; 3, unsigned certificate structure.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Features Section */}
      <section id="features" className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-20 border-t border-[#334155]/40">
        <div className="text-center mb-16">
          <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl mb-4">
            Enterprise Cybersecurity Capabilities
          </h2>
          <p className="text-slate-400 max-w-2xl mx-auto">
            Sentinel AI processes network activities, files, and links using advanced NLP and heuristic feature classifiers to isolate breaches before they spread.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-8">
          {/* Feature Card 1 */}
          <div className="p-6 rounded-xl bg-[#1E293B]/40 border border-slate-800/80 hover:border-blue-500/40 hover:bg-[#1E293B]/70 transition-all duration-300 group">
            <ShieldAlert className="w-10 h-10 text-blue-400 mb-4 group-hover:text-cyan-400 transition-colors" />
            <h3 className="text-lg font-bold text-white mb-2">Cybersecurity Threat Detection</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Detect malicious nodes, payload vectors, and malicious behaviors across external endpoints.
            </p>
          </div>
          
          {/* Feature Card 2 */}
          <div className="p-6 rounded-xl bg-[#1E293B]/40 border border-slate-800/80 hover:border-blue-500/40 hover:bg-[#1E293B]/70 transition-all duration-300 group">
            <Cpu className="w-10 h-10 text-blue-400 mb-4 group-hover:text-cyan-400 transition-colors" />
            <h3 className="text-lg font-bold text-white mb-2">Security AI</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Trained Scikit-learn predictive classifiers evaluate threat vectors accurately without requiring external API dependencies.
            </p>
          </div>
          
          {/* Feature Card 3 */}
          <div className="p-6 rounded-xl bg-[#1E293B]/40 border border-slate-800/80 hover:border-blue-500/40 hover:bg-[#1E293B]/70 transition-all duration-300 group">
            <Eye className="w-10 h-10 text-blue-400 mb-4 group-hover:text-cyan-400 transition-colors" />
            <h3 className="text-lg font-bold text-white mb-2">Explainable AI (XAI)</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Provides detailed breakdowns of decision factors and weights showing operators *why* URL or email blocks occurred.
            </p>
          </div>

          {/* Feature Card 4 */}
          <div className="p-6 rounded-xl bg-[#1E293B]/40 border border-slate-800/80 hover:border-blue-500/40 hover:bg-[#1E293B]/70 transition-all duration-300 group">
            <Terminal className="w-10 h-10 text-blue-400 mb-4 group-hover:text-cyan-400 transition-colors" />
            <h3 className="text-lg font-bold text-white mb-2">Phishing URL Detection</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Extracts structure metrics like length, dots, hiphens, special symbols, and keywords to identify target redirection scams.
            </p>
          </div>

          {/* Feature Card 5 */}
          <div className="p-6 rounded-xl bg-[#1E293B]/40 border border-slate-800/80 hover:border-blue-500/40 hover:bg-[#1E293B]/70 transition-all duration-300 group">
            <Mail className="w-10 h-10 text-blue-400 mb-4 group-hover:text-cyan-400 transition-colors" />
            <h3 className="text-lg font-bold text-white mb-2">Email Threat Detection</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              TF-IDF text vectorizers parse email subject line metrics and body urgency to isolate social engineering attempts.
            </p>
          </div>

          {/* Feature Card 6 */}
          <div className="p-6 rounded-xl bg-[#1E293B]/40 border border-slate-800/80 hover:border-blue-500/40 hover:bg-[#1E293B]/70 transition-all duration-300 group">
            <Activity className="w-10 h-10 text-blue-400 mb-4 group-hover:text-cyan-400 transition-colors" />
            <h3 className="text-lg font-bold text-white mb-2">Anomaly Detection</h3>
            <p className="text-sm text-slate-400 leading-relaxed">
              Continuously reviews database access history and login attempts logs to identify brute force behaviors and anomalies.
            </p>
          </div>
        </div>
      </section>

      {/* Explainable AI Highlight */}
      <section id="xai" className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-20 border-t border-[#334155]/40">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-cyan-500/30 bg-cyan-500/10 text-xs text-cyan-400 mb-4 font-semibold">
              <Eye className="w-3.5 h-3.5" /> Explainable AI (XAI)
            </div>
            <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl mb-6">
              AI Transparency You Can Verify
            </h2>
            <p className="text-slate-400 mb-6 leading-relaxed">
              Legacy cybersecurity platforms act as closed black boxes. Sentinel AI uses model coefficient inspection to explain exactly what indicators caused the detection.
            </p>
            <div className="space-y-4">
              <div className="flex items-start gap-3">
                <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                <p className="text-sm text-slate-300"><strong className="text-white">Coefficient Breakdown:</strong> Shows exact weights of words and structures contributing to classifications.</p>
              </div>
              <div className="flex items-start gap-3">
                <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                <p className="text-sm text-slate-300"><strong className="text-white">Playbook Generation:</strong> Provides clear response operations aligned with the threat category.</p>
              </div>
              <div className="flex items-start gap-3">
                <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                <p className="text-sm text-slate-300"><strong className="text-white">PDF/CSV Logs Auditing:</strong> Download detailed threat intelligence sheets for compliance records.</p>
              </div>
            </div>
          </div>
          <div className="p-6 rounded-xl bg-[#0F172A] border border-slate-800 glass-panel-glow">
            <h3 className="text-sm uppercase tracking-wider font-semibold text-cyan-400 mb-4 flex items-center gap-2">
              <Terminal className="w-4 h-4" /> AI Diagnostics Console
            </h3>
            <div className="font-mono text-xs space-y-3 text-slate-400">
              <p className="text-blue-400">&gt; Initiating feature weight evaluation...</p>
              <div className="p-3 rounded bg-slate-950 border border-slate-900 space-y-2">
                <p className="text-white">URL: login.verify-security-bankofamerica.com/auth</p>
                <div className="w-full bg-slate-900 rounded-full h-1.5 overflow-hidden">
                  <div className="bg-red-500 h-full w-[88%]" />
                </div>
                <div className="flex justify-between text-[10px] text-slate-500">
                  <span>Score: 88% (High Threat)</span>
                  <span>Category: Phishing Website</span>
                </div>
              </div>
              <p className="text-slate-500">// Feature contribution breakdown:</p>
              <ul className="space-y-1 text-slate-300">
                <li className="flex justify-between"><span>* contains_sensitive_word ("login"):</span> <span className="text-red-400">+2.45 coefficient</span></li>
                <li className="flex justify-between"><span>* multi_subdomain_dots (count: 3):</span> <span className="text-red-400">+1.89 coefficient</span></li>
                <li className="flex justify-between"><span>* character_count (length: 49):</span> <span className="text-slate-500">+0.12 coefficient</span></li>
                <li className="flex justify-between"><span>* raw_ip_address_not_resolved:</span> <span className="text-emerald-400">0.00 (Neutral)</span></li>
              </ul>
              <p className="text-emerald-400 font-semibold">&gt; Recommended action: DNS isolation playbook initiated.</p>
            </div>
          </div>
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-20 border-t border-[#334155]/40">
        <div className="text-center mb-16">
          <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl mb-4">
            Security Scan Pipeline
          </h2>
          <p className="text-slate-400 max-w-2xl mx-auto">
            From ingestion to automated quarantine playbooks, Sentinel AI processes indicators in seven robust steps.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-7 gap-4 text-center">
          {[
            { step: "01", name: "User Login", desc: "Access the scanner console securely." },
            { step: "02", name: "Submit Targets", desc: "Submit URL, Email, or upload Files." },
            { step: "03", name: "AI Analysis", desc: "Features extraction & TF-IDF vector mapping." },
            { step: "04", name: "Classification", desc: "Identify threat and score danger probability." },
            { step: "05", name: "Explainable AI", desc: "Generate transparent model parameters reasons." },
            { step: "06", name: "Mitigation Plan", desc: "Guided playbooks show actionable steps." },
            { step: "07", name: "Security Report", desc: "Export detailed compliance PDF and CSV reports." },
          ].map((item, index) => (
            <div key={index} className="relative p-4 rounded-lg bg-[#1E293B]/30 border border-slate-800/80">
              <div className="text-2xl font-black text-blue-500/60 mb-2">{item.step}</div>
              <h4 className="text-sm font-bold text-white mb-1">{item.name}</h4>
              <p className="text-xs text-slate-400 leading-relaxed">{item.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* About Section */}
      <section id="about" className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-20 border-t border-[#334155]/40">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-12 items-center">
          <div className="order-2 lg:order-1 relative rounded-xl border border-slate-800 bg-[#0F172A] p-6 glass-panel overflow-hidden">
            <div className="absolute top-0 right-0 p-4 text-cyan-400/20"><Database className="w-32 h-32" /></div>
            <h3 className="text-lg font-bold text-white mb-4">Enterprise Architecture</h3>
            <div className="space-y-4 font-mono text-xs text-slate-400">
              <p className="text-slate-300">// Sentinel AI Core Stack Summary</p>
              <p><strong className="text-white">Database:</strong> MySQL relational storage with structured indexes, foreign keys, and audit logging tables mapping logins and system changes.</p>
              <p><strong className="text-white">API Framework:</strong> FastAPI backend delivering low-latency endpoints for predictions, settings updates, and reporting actions.</p>
              <p><strong className="text-white">Intelligence:</strong> Standardized Scikit-learn vectors and model pipelines saved as joblib binaries, loading at startup for local inference loops.</p>
            </div>
          </div>
          <div className="order-1 lg:order-2">
            <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl mb-6">
              About Sentinel AI
            </h2>
            <p className="text-slate-400 mb-6 leading-relaxed">
              Sentinel AI is an enterprise AI-powered cybersecurity platform designed to protect organizational infrastructure by detecting, classifying, analyzing, and recommending responses to cyber threats in real-time.
            </p>
            <p className="text-slate-400 mb-8 leading-relaxed">
              Developed as a proof of concept for the national AI innovation competition, Sentinel AI shows how modern machine learning models can assist SOC analysts, converting security tasks into automated, explainable workflows.
            </p>
            <div className="flex gap-8">
              <div>
                <div className="text-3xl font-black text-cyan-400 mb-1">96.5%</div>
                <div className="text-xs text-slate-500 uppercase font-semibold">Email Phishing Accuracy</div>
              </div>
              <div>
                <div className="text-3xl font-black text-blue-500 mb-1">94.2%</div>
                <div className="text-xs text-slate-500 uppercase font-semibold">URL Classification Rate</div>
              </div>
              <div>
                <div className="text-3xl font-black text-emerald-400 mb-1">&lt; 1.5s</div>
                <div className="text-xs text-slate-500 uppercase font-semibold">Mean Ingestion Latency</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* FAQ Accordion Section */}
      <section id="faq" className="mx-auto max-w-4xl px-4 sm:px-6 lg:px-8 py-20 border-t border-[#334155]/40">
        <div className="text-center mb-12">
          <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl mb-4">
            Frequently Asked Questions
          </h2>
          <p className="text-slate-400">
            Have questions about integrations or model retraining? Check our FAQ details below.
          </p>
        </div>

        <div className="space-y-4">
          {faqs.map((faq, index) => (
            <div 
              key={index} 
              className="rounded-lg bg-[#1E293B]/30 border border-slate-800/80 overflow-hidden transition-all duration-200"
            >
              <button
                onClick={() => toggleFaq(index)}
                className="w-full px-6 py-4 flex items-center justify-between text-left font-semibold text-white hover:text-cyan-400 transition-colors"
              >
                <span>{faq.q}</span>
                <ChevronDown className={`w-4 h-4 text-slate-400 transition-transform duration-200 ${activeFaq === index ? 'rotate-180' : ''}`} />
              </button>
              {activeFaq === index && (
                <div className="px-6 pb-5 pt-1 text-sm text-slate-400 border-t border-slate-800/60 leading-relaxed font-sans">
                  {faq.a}
                </div>
              )}
            </div>
          ))}
        </div>
      </section>

      {/* Contact Section */}
      <section id="contact" className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-20 border-t border-[#334155]/40">
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-12">
          <div>
            <h2 className="text-3xl font-bold tracking-tight text-white sm:text-4xl mb-6">
              Connect With Us
            </h2>
            <p className="text-slate-400 mb-8 leading-relaxed">
              Have questions regarding competition evaluations, system code, or deploying Sentinel AI locally? Send our team a message or connect via support contacts.
            </p>
            <div className="space-y-6">
              <div className="flex items-center gap-4 text-slate-300">
                <div className="w-10 h-10 rounded-lg bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-400">
                  <Mail className="w-5 h-5" />
                </div>
                <div>
                  <div className="text-xs text-slate-500 font-semibold uppercase">Email Address</div>
                  <div className="text-sm font-medium">support@sentinelai.org</div>
                </div>
              </div>
              <div className="flex items-center gap-4 text-slate-300">
                <div className="w-10 h-10 rounded-lg bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-400">
                  <Phone className="w-5 h-5" />
                </div>
                <div>
                  <div className="text-xs text-slate-500 font-semibold uppercase">Telephone Center</div>
                  <div className="text-sm font-medium">+1 (800) AI-GUARD</div>
                </div>
              </div>
              <div className="flex items-center gap-4 text-slate-300">
                <div className="w-10 h-10 rounded-lg bg-blue-500/10 border border-blue-500/20 flex items-center justify-center text-blue-400">
                  <MapPin className="w-5 h-5" />
                </div>
                <div>
                  <div className="text-xs text-slate-500 font-semibold uppercase">Operations Headquarters</div>
                  <div className="text-sm font-medium">Cyber Innovation Pavilion, San Francisco, CA</div>
                </div>
              </div>
            </div>
          </div>
          <div className="p-8 rounded-xl bg-[#1E293B]/30 border border-slate-800 glass-panel">
            <h3 className="text-lg font-bold text-white mb-6">Inquiry Form</h3>
            <form onSubmit={handleContactSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-2 uppercase tracking-wide">Full Name</label>
                <input 
                  type="text" 
                  value={contactName}
                  onChange={(e) => setContactName(e.target.value)}
                  placeholder="Security Specialist"
                  className="w-full h-11 px-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 text-sm outline-none text-white transition-colors"
                  required
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-2 uppercase tracking-wide">Email Address</label>
                <input 
                  type="email" 
                  value={contactEmail}
                  onChange={(e) => setContactEmail(e.target.value)}
                  placeholder="analyst@enterprise.com"
                  className="w-full h-11 px-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 text-sm outline-none text-white transition-colors"
                  required
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-400 mb-2 uppercase tracking-wide">Message Details</label>
                <textarea 
                  rows={4}
                  value={contactMessage}
                  onChange={(e) => setContactMessage(e.target.value)}
                  placeholder="Write message details..."
                  className="w-full p-4 rounded-lg bg-[#020617] border border-slate-800 focus:border-cyan-400 focus:ring-1 focus:ring-cyan-400 text-sm outline-none text-white transition-colors resize-none"
                  required
                />
              </div>
              <button 
                type="submit"
                className="w-full h-11 rounded-lg bg-blue-600 hover:bg-blue-500 font-semibold transition-colors duration-200 cursor-pointer shadow-[0_0_15px_rgba(59,130,246,0.3)] flex items-center justify-center gap-2"
              >
                Send Message
              </button>
              {contactSuccess && (
                <div className="p-3 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400 text-xs font-semibold text-center mt-4">
                  Inquiry sent successfully. Our team will contact you shortly.
                </div>
              )}
            </form>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-[#334155]/40 bg-[#0F172A]/40 py-12">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 flex flex-col md:flex-row items-center justify-between gap-6">
          <Logo />
          <div className="flex flex-wrap items-center gap-6 text-sm text-slate-400">
            <Link to="/login" className="hover:text-cyan-400 transition-colors">Portal Login</Link>
            <a href="#features" className="hover:text-cyan-400 transition-colors">Features</a>
            <a href="#xai" className="hover:text-cyan-400 transition-colors">Security AI</a>
            <span className="text-slate-600">|</span>
            <span className="text-slate-500 text-xs">Privacy Policy</span>
            <span className="text-slate-500 text-xs">Terms of Use</span>
          </div>
          <div className="flex items-center gap-4 text-slate-400">
            <a href="https://github.com" className="hover:text-white transition-colors" aria-label="GitHub"><Github className="w-5 h-5" /></a>
            <a href="https://linkedin.com" className="hover:text-white transition-colors" aria-label="LinkedIn"><Linkedin className="w-5 h-5" /></a>
          </div>
        </div>
        <div className="text-center mt-8 text-xs text-slate-600">
          &copy; {new Date().getFullYear()} SENTINEL AI. All rights reserved. Registered entry for the National AI Innovation Competition.
        </div>
      </footer>
    </div>
  );
}
