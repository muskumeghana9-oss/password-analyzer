import React, { useState, useEffect } from "react";
import { 
  Shield, 
  Key, 
  Lock, 
  Unlock, 
  Eye, 
  EyeOff, 
  Check, 
  X, 
  Sparkles, 
  RotateCcw, 
  BookOpen, 
  RefreshCw, 
  Server, 
  Gauge, 
  Plus, 
  User, 
  History, 
  Activity, 
  Cpu, 
  Zap, 
  Clock, 
  Hash, 
  ArrowRight,
  Info
} from "lucide-react";
import { PasswordAnalysis, SecurityPolicy, MockUserProfile, CryptographyConcept } from "./types";

export default function App() {
  // Password Analysis State
  const [passwordInput, setPasswordInput] = useState("");
  const [isReveal, setIsReveal] = useState(false);
  const [analysis, setAnalysis] = useState<PasswordAnalysis | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);

  // Password Generator State
  const [genType, setGenType] = useState<"random" | "diceware">("diceware");
  const [genLength, setGenLength] = useState(16);
  const [genUpper, setGenUpper] = useState(true);
  const [genNumbers, setGenNumbers] = useState(true);
  const [genSymbols, setGenSymbols] = useState(true);
  const [genSeparator, setGenSeparator] = useState("-");
  const [generatedResult, setGeneratedResult] = useState<string>("");
  const [generatedStory, setGeneratedStory] = useState<string | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);

  // Simulation Profile State
  const [usernameInput, setUsernameInput] = useState("enterprise_user");
  const [simPassword, setSimPassword] = useState("");
  const [registerSuccess, setRegisterSuccess] = useState<string | null>(null);
  const [simError, setSimError] = useState<string | null>(null);
  const [simUser, setSimUser] = useState<MockUserProfile | null>(null);
  const [simPolicy, setSimPolicy] = useState<SecurityPolicy>({
    minLength: 12,
    requireUppercase: true,
    requireLowercase: true,
    requireNumbers: true,
    requireSymbols: true,
    preventHistoryCount: 5,
    maxSimilarityPercentage: 75
  });

  // Hashing Sandbox State
  const [hashInput, setHashInput] = useState("admin123");
  const [hashSalt, setHashSalt] = useState("salt_demo_99");
  const [hashWorkFactor, setHashWorkFactor] = useState(8);
  const [hashResult, setHashResult] = useState<{
    fastHash: string;
    fastComputeTimeMs: number;
    slowHash: string;
    slowIterations: number;
    slowComputeTimeMs: number;
    theory: string;
  } | null>(null);
  const [isHashing, setIsHashing] = useState(false);

  // Selected educational concept index
  const [currentConcept, setCurrentConcept] = useState<string>("entropy");

  // Educational Concept DB
  const CONCEPTS: CryptographyConcept[] = [
    {
      id: "entropy",
      title: "Entropy vs. Complexity (Length is King)",
      summary: "Understand why a long phrase crushes short complex strings in real-world security math.",
      fullMarkdown: `Most legacy web password meters suggest matching complex character patterns to check boxes. Modern cryptographic recommendations (SP 800-63B) highlight **Length** as the primary buffer against offline guessing.

Math comparison:
- Consider a complex password: **\`P@ss1!\`** (6 chars, letters/symbols/numbers). Characters selected from a pool of ~94. Entropy = 6 * log2(94) = **39.3 bits**.
- Consider a simple phrase: **\`timber-golden-koala-island\`** (26 characters, lowercase only). Picked from 100 simple words. Entropy = 4 * log2(100) ≈ **26.5 bits** (if picked randomly), or purely considering raw pool characters (26 pool + 1 symbol = 27): 27 * log2(27) ≈ **128 bits** from a brute-force viewer!

Brute-forcing **\`P@ss1!\`** on a standard GPU rig takes under a second offline, while the phrase would baffle standard arrays for centuries.`
    },
    {
      id: "hashing",
      title: "Hashing, Salts, & Pepper",
      summary: "Why we never store plain-text passwords and how unique salting blocks rainbow-table lookup tables.",
      fullMarkdown: `Websites must never save text representations of passwords. Instead, they transform them through a cryptographic hash function (like SHA-256).

- **What is Hashing?**: A mathematical function that converts arbitrary payloads into a fixed-length string of bits, which is irreversible.
- **Why are Salts needed?**: If two users use the password \`Password123!\`, their hashes are identical. Hackers build huge lookup tables ("Rainbow Tables") of pre-computed hashes. A **Salt** is a randomized string combined with the password BEFORE hashing. This ensures a unique resulting hash for every single profile creation, completely breaking pre-computed table attacks.
- **What is Pepper?**: Unlike a salt (stored in the DB alongside the user profile), a **Pepper** is a secret constant stored entirely elsewhere (e.g. key vault or environment setups), providing defence-in-depth.`
    },
    {
      id: "stretching",
      title: "Key Stretching Techniques",
      summary: "Deliberate slowing of functions (like Bcrypt, Argon2) to handicap professional hacking hardware rigs.",
      fullMarkdown: `Standard hashing digests like **SHA-256** are engineered to run exceptionally fast. Google server components often hash millions of objects per second. However, this velocity works directly against passwords: a hacker who gains access to a hashed DB can test billions of password guesses every second.

**Key Stretching** libraries (Argon2id, Bcrypt, PBKDF2) integrate an intentional Work Factor. They rerun the compression core tens of thousands of times. This raises verification latency per try from nanoseconds to **hundreds of milliseconds**.

While a 100ms lag is completely imperceptible to a logging user, it caps high-speed offline decryption speeds from 10 billion keys/sec down to 10 keys/sec per server core.`
    },
    {
      id: "levenshtein",
      title: "The Danger of Password Incrementation",
      summary: "How similarity policy rules prevent guessing patterns (like Summer2025! to Summer2026!).",
      fullMarkdown: `Up to 40% of corporate users bypass password rotation limits by applying minor incrementations. This transforms password rules into a predictability field day for spear-phishing campaigns.

- The **Levenshtein Distance** is a metric calculation measuring the minimum number of single-character edits (insertions, deletions or substitutions) required to change one word into another.
- Enterprise portals utilize similarity filters to check if a new password is structurally alike to recent past passwords. If the similarity is greater than e.g. 70%, the server rejects the proposal to stop attackers from easily guessing next combinations.`
    }
  ];

  // Run initial password quality analysis on mount / inputs
  useEffect(() => {
    analyzeString(passwordInput);
  }, [passwordInput]);

  const analyzeString = async (pwd: string) => {
    if (!pwd) {
      setAnalysis(null);
      return;
    }
    setIsAnalyzing(true);
    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password: pwd }),
      });
      const data = await response.json();
      setAnalysis(data);
    } catch (err) {
      console.error(err);
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleGenerate = async () => {
    setIsGenerating(true);
    setGeneratedStory(null);
    try {
      const response = await fetch("/api/suggest", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          type: genType,
          length: genLength,
          includeUppercase: genUpper,
          includeNumbers: genNumbers,
          includeSymbols: genSymbols,
          separator: genSeparator
        })
      });
      const data = await response.json();
      setGeneratedResult(data.password);
      if (data.story) {
        setGeneratedStory(data.story);
      }
    } catch (err) {
      console.error(err);
    } finally {
      setIsGenerating(false);
    }
  };

  const handleRegisterMockUser = async () => {
    setRegisterSuccess(null);
    setSimError(null);
    try {
      const response = await fetch("/api/user/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: usernameInput,
          password: simPassword,
          policy: simPolicy
        })
      });
      const data = await response.json();
      if (!response.ok) {
        setSimError(data.error || "Failed to register simulated profile.");
      } else {
        setSimUser(data.profile);
        setRegisterSuccess(`User "${usernameInput}" initialized and saved to simulated volatile databases!`);
        setSimPassword("");
        // Reload profile state
        fetchProfile();
      }
    } catch (err) {
      setSimError("Server connection error during initialization simulation.");
    }
  };

  const fetchProfile = async () => {
    try {
      const response = await fetch("/api/user/profile", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: usernameInput })
      });
      const data = await response.json();
      if (response.ok) {
        setSimUser(data);
      }
    } catch (err) {
      console.error(err);
    }
  };

  const handleUpdatePassword = async () => {
    setRegisterSuccess(null);
    setSimError(null);
    try {
      const response = await fetch("/api/user/update-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: usernameInput,
          newPassword: simPassword,
          policy: simPolicy
        })
      });
      const data = await response.json();
      if (!response.ok) {
        setSimError(data.error || "Password rejected by policy guidelines.");
      } else {
        setSimUser(data.profile);
        setRegisterSuccess("Database storage updated! Password changed successfully with high-entropy verification.");
        setSimPassword("");
      }
    } catch (err) {
      setSimError("Server simulation error during updating credential hash.");
    }
  };

  const runHashingSandbox = async () => {
    setIsHashing(true);
    try {
      const response = await fetch("/api/crypto/hash", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          inputString: hashInput,
          salt: hashSalt,
          workFactor: hashWorkFactor
        })
      });
      const data = await response.json();
      setHashResult(data);
    } catch (err) {
      console.error(err);
    } finally {
      setIsHashing(false);
    }
  };

  // Run default sandbox hash calculation on init
  useEffect(() => {
    runHashingSandbox();
  }, []);

  // Pre-fill active analyzer with the generated or selected password
  const usePasswordInAnalyzer = (pwd: string) => {
    setPasswordInput(pwd);
    // Smooth scroll back to top of the analyzer
    const el = document.getElementById("analyzer-portal");
    if (el) {
      el.scrollIntoView({ behavior: "smooth" });
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 font-sans selection:bg-emerald-500 selection:text-white antialiased">
      {/* Decorative ambient background spots */}
      <div className="absolute top-0 left-1/4 w-96 h-96 bg-emerald-600/10 rounded-full blur-[120px] pointer-events-none"></div>
      <div className="absolute top-1/3 right-1/4 w-96 h-96 bg-blue-600/10 rounded-full blur-[120px] pointer-events-none"></div>

      {/* Main Container */}
      <div className="max-w-7xl mx-auto px-4 py-8 relative">
        
        {/* Header & Title Section */}
        <header className="mb-10 text-center md:text-left border-b border-slate-900 pb-8 flex flex-col md:flex-row md:items-center justify-between gap-6" id="app-header">
          <div>
            <div className="flex items-center justify-center md:justify-start gap-3 mb-1">
              <span className="p-2 bg-emerald-500/10 text-emerald-400 rounded-xl border border-emerald-500/25">
                <Shield className="w-8 h-8" />
              </span>
              <h1 className="text-3xl font-bold tracking-tight bg-gradient-to-r from-white via-slate-100 to-slate-400 bg-clip-text text-transparent">
                Password Strength Analyzer
              </h1>
            </div>
            <p className="text-slate-400 text-sm mt-2 max-w-2xl">
              An interactive cryptographic playground to evaluate password security, audit real-time entropy metrics, simulate historical reuse database constraints, and study password stretching algorithms.
            </p>
          </div>
          <div className="flex flex-wrap justify-center md:justify-end gap-3 text-xs font-mono">
            <span className="px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-slate-400 inline-flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-emerald-400" /> UTC Sandbox
            </span>
            <span className="px-3 py-1.5 rounded-full bg-emerald-950 text-emerald-400 border border-emerald-800/50 inline-flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5" /> High Entropy Check Enabled
            </span>
          </div>
        </header>

        {/* Outer Dashboard Matrix */}
        <main className="grid grid-cols-1 lg:grid-cols-12 gap-8 text-sm">
          
          {/* LEFT 7 PANELS COLUMN */}
          <div className="lg:col-span-7 space-y-8">
            
            {/* PORTAL 1: Real-time Analyzer */}
            <section id="analyzer-portal" className="bg-slate-900/60 backdrop-blur-md rounded-2xl border border-slate-800 p-6 shadow-xl relative overflow-hidden">
              <div className="absolute top-0 right-0 w-32 h-32 bg-emerald-500/5 rounded-full blur-2xl"></div>
              
              <div className="flex items-center justify-between mb-5">
                <div className="flex items-center gap-2">
                  <Gauge className="w-5 h-5 text-emerald-400" />
                  <h2 className="text-lg font-semibold tracking-tight">Interactive Cryptographic Evaluation</h2>
                </div>
                <span className="text-xs text-slate-400 font-mono">Real-time Check</span>
              </div>

              {/* Input Field Form */}
              <div className="space-y-4">
                <div className="relative">
                  <label htmlFor="pwd-analyzer-input" className="block text-slate-400 mb-1 text-xs font-semibold uppercase tracking-wider font-mono">
                    Enter Password to Audit
                  </label>
                  <div className="relative">
                    <input
                      id="pwd-analyzer-input"
                      type={isReveal ? "text" : "password"}
                      value={passwordInput}
                      onChange={(e) => setPasswordInput(e.target.value)}
                      placeholder="Type a password (e.g. Charlie-99-sunset!)"
                      className="w-full bg-slate-950/90 border border-slate-800 focus:border-emerald-500/70 focus:ring-1 focus:ring-emerald-500 rounded-xl px-4 py-3.5 pr-12 text-base font-mono text-white transition-all placeholder:text-slate-600 outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setIsReveal(!isReveal)}
                      className="absolute right-3.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300 transition-colors p-1"
                      title={isReveal ? "Hide secret" : "Reveal secret"}
                    >
                      {isReveal ? <EyeOff className="w-4.5 h-4.5" /> : <Eye className="w-4.5 h-4.5" />}
                    </button>
                  </div>
                </div>

                {passwordInput.length === 0 ? (
                  <div className="p-8 border border-dashed border-slate-800 rounded-xl text-center text-slate-500">
                    <Key className="w-8 h-8 mx-auto mb-2 opacity-30 text-slate-400" />
                    <p className="text-xs font-mono">Ready to audit. Input values above to trigger real-time cryptographics metrics.</p>
                  </div>
                ) : (
                  <div className="space-y-6">
                    
                    {/* Meter Gauge Visualizer */}
                    {analysis && (
                      <div className="space-y-3 bg-slate-950/40 p-4 rounded-xl border border-slate-850">
                        {/* Summary Header */}
                        <div className="flex items-center justify-between text-xs">
                          <div>
                            <span className="font-mono text-slate-400">Security Score: </span>
                            <span className="font-semibold text-lg ml-1 font-mono text-white">{analysis.score}/100</span>
                          </div>
                          <div>
                            <span className="font-mono text-slate-400">Classification: </span>
                            <span className={`px-2 py-0.5 rounded font-mono text-xs font-semibold ${
                              analysis.rating === 'Highly Secure' ? 'bg-emerald-950 text-emerald-400 border border-emerald-800/50' :
                              analysis.rating === 'Strong' ? 'bg-teal-950 text-teal-400 border border-teal-800/50' :
                              analysis.rating === 'Medium' ? 'bg-amber-950 text-amber-400 border border-amber-850/50' :
                              'bg-rose-950 text-rose-400 border border-rose-900/50'
                            }`}>
                              {analysis.rating}
                            </span>
                          </div>
                        </div>

                        {/* Visual Progress Bar */}
                        <div className="w-full bg-slate-900 rounded-full h-2.5 overflow-hidden">
                          <div 
                            className={`h-full transition-all duration-300 ${
                              analysis.score >= 85 ? 'bg-emerald-500' :
                              analysis.score >= 65 ? 'bg-teal-500' :
                              analysis.score >= 45 ? 'bg-amber-500' :
                              'bg-rose-500'
                            }`}
                            style={{ width: `${analysis.score}%` }}
                          ></div>
                        </div>

                        {/* Real-time Math Breakdown */}
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs pt-2 border-t border-slate-900 text-slate-400 font-mono">
                          <div>
                            <div className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold">Length</div>
                            <div className="text-slate-200 mt-0.5">{analysis.length} characters</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold">Formula Entropy</div>
                            <div className="text-slate-200 mt-0.5 text-emerald-400 font-semibold">{analysis.entropy} bits</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold">Pool Space (R)</div>
                            <div className="text-slate-200 mt-0.5">{analysis.characterPoolSize} possibilities</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-slate-500 uppercase tracking-widest font-semibold">Blacklisted?</div>
                            <div className={`mt-0.5 font-bold ${analysis.isCommon ? 'text-rose-400' : 'text-emerald-400'}`}>
                              {analysis.isCommon ? "YES (Blacklisted)" : "Clean"}
                            </div>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Complexity Bars: Character Distribution */}
                    {analysis && (
                      <div>
                        <h3 className="text-xs font-semibold uppercase tracking-wider font-mono text-slate-400 mb-2">Character Set Diversity Breakdown</h3>
                        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 font-mono text-xs">
                          <div className="bg-slate-950/80 p-2 rounded border border-slate-900 flex justify-between items-center">
                            <span className="text-slate-500">Lowercase (a-z)</span>
                            <span className="text-emerald-400 font-bold">{analysis.breakdown.lowercase}</span>
                          </div>
                          <div className="bg-slate-950/80 p-2 rounded border border-slate-900 flex justify-between items-center">
                            <span className="text-slate-500">Uppercase (A-Z)</span>
                            <span className="text-teal-400 font-bold">{analysis.breakdown.uppercase}</span>
                          </div>
                          <div className="bg-slate-950/80 p-2 rounded border border-slate-900 flex justify-between items-center">
                            <span className="text-slate-500">Numeric (0-9)</span>
                            <span className="text-amber-400 font-bold">{analysis.breakdown.numbers}</span>
                          </div>
                          <div className="bg-slate-950/80 p-2 rounded border border-slate-900 flex justify-between items-center">
                            <span className="text-slate-500">Symbols (!@#)</span>
                            <span className="text-pink-400 font-bold">{analysis.breakdown.symbols}</span>
                          </div>
                          <div className="bg-slate-950/80 p-2 rounded border border-slate-900 col-span-2 sm:col-span-1 flex justify-between items-center">
                            <span className="text-slate-500">Uniques</span>
                            <span className="text-blue-400 font-bold">{analysis.breakdown.uniques}</span>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Crack Times Estimates (Key visual highlight) */}
                    {analysis && (
                      <div className="py-2">
                        <h3 className="text-xs font-semibold uppercase tracking-wider font-mono text-slate-400 mb-2 flex items-center gap-1">
                          <Cpu className="w-3.5 h-3.5 text-indigo-400" /> Expected Offline vs. Online Crack Complexity
                        </h3>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                          <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-900 font-mono text-xs text-slate-400 flex flex-col justify-between">
                            <span className="text-slate-500 text-[10px] uppercase font-semibold">User Login API Rate Limit (100 req/min)</span>
                            <span className="text-slate-200 mt-1 font-bold text-sm block">{analysis.crackTimes.throttledOnline}</span>
                            <div className="text-[10px] text-slate-600 mt-1">Simulates secure web gateways.</div>
                          </div>
                          <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-900 font-mono text-xs text-slate-400 flex flex-col justify-between">
                            <span className="text-slate-500 text-[10px] uppercase font-semibold">Fast API Endpoint (10,000 req/sec)</span>
                            <span className={`mt-1 font-bold text-sm block ${
                              analysis.crackTimes.unthrottledOnline.includes("second") || analysis.crackTimes.unthrottledOnline.includes("minute") || analysis.crackTimes.unthrottledOnline === 'Instant'
                                ? 'text-rose-400' : 'text-slate-200'
                            }`}>{analysis.crackTimes.unthrottledOnline}</span>
                            <div className="text-[10px] text-slate-600 mt-1">Simulates unthrottled microservice backdoors.</div>
                          </div>
                          <div className="bg-slate-950/60 p-3 rounded-lg border border-slate-900 font-mono text-xs text-slate-400 flex flex-col justify-between">
                            <span className="text-slate-500 text-[10px] uppercase font-semibold">Offline Crack Core Array (100B try/sec)</span>
                            <span className={`mt-1 font-semibold text-sm block ${
                              analysis.score >= 85 ? 'text-emerald-400 font-bold' : 
                              analysis.score >= 65 ? 'text-emerald-500/80' : 
                              'text-rose-450 font-bold'
                            }`}>{analysis.crackTimes.offlineBruteForce}</span>
                            <div className="text-[10px] text-slate-600 mt-1">Custom multi-GPU clusters offline calculations.</div>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Recommendations Alerts (Warnings vs suggestions) */}
                    {analysis && (
                      <div className="space-y-2 border-t border-slate-900 pt-4">
                        {analysis.warnings.length > 0 && (
                          <div className="bg-rose-950/20 border border-rose-900/40 rounded-lg p-3 text-rose-300">
                            <div className="font-semibold text-xs flex items-center gap-1.5 font-mono">
                              <X className="w-3.5 h-3.5 text-rose-400" /> VULNERABILITY ADVISORY DETECTED
                            </div>
                            <ul className="list-disc pl-4 mt-1 text-slate-300 text-xs space-y-0.5 font-sans">
                              {analysis.warnings.map((warn, i) => (
                                <li key={i}>{warn}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                        <div className="bg-emerald-950/20 border border-emerald-900/40 rounded-lg p-3 text-emerald-350">
                          <div className="font-semibold text-xs flex items-center gap-1.5 font-mono text-emerald-400">
                            <Check className="w-3.5 h-3.5" /> REINFORCEMENT SUGGESTIONS
                          </div>
                          <ul className="list-disc pl-4 mt-1 text-slate-350 text-xs space-y-0.5 font-sans">
                            {analysis.suggestions.map((sug, i) => (
                              <li key={i}>{sug}</li>
                            ))}
                          </ul>
                        </div>
                      </div>
                    )}

                  </div>
                )}
              </div>
            </section>

            {/* PORTAL 2: Password Generator & Mnemonic Memorability */}
            <section id="generator-portal" className="bg-slate-900/60 backdrop-blur-md rounded-2xl border border-slate-800 p-6 shadow-xl relative overflow-hidden">
              <div className="absolute top-0 left-0 w-32 h-32 bg-blue-500/5 rounded-full blur-2xl"></div>

              <div className="flex items-center justify-between mb-5">
                <div className="flex items-center gap-2">
                  <Sparkles className="w-5 h-5 text-indigo-400" />
                  <h2 className="text-lg font-semibold tracking-tight">Mnemonic & Alternative Passphrase Generator</h2>
                </div>
                <span className="text-xs text-indigo-400 font-mono">AI Memorable Assistance</span>
              </div>

              {/* Toggles */}
              <div className="grid grid-cols-1 md:grid-cols-12 gap-5 mb-5 font-mono text-xs">
                
                {/* Generation Type Selection */}
                <div className="md:col-span-5 space-y-2">
                  <span className="text-slate-550 block font-semibold text-[10px] uppercase tracking-wider">Methodology Type</span>
                  <div className="flex rounded-lg bg-slate-950 p-1 border border-slate-900">
                    <button
                      type="button"
                      onClick={() => setGenType("diceware")}
                      className={`flex-1 py-1.5 text-center text-[11px] font-semibold rounded-md transition-all ${
                        genType === "diceware" ? "bg-indigo-600 text-white shadow" : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Mnemonic Phrase
                    </button>
                    <button
                      type="button"
                      onClick={() => setGenType("random")}
                      className={`flex-1 py-1.5 text-center text-[11px] font-semibold rounded-md transition-all ${
                        genType === "random" ? "bg-indigo-600 text-white shadow" : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      Secure Code
                    </button>
                  </div>
                </div>

                {/* Length and Separators */}
                <div className="md:col-span-7 space-y-2">
                  {genType === "random" ? (
                    <div>
                      <span className="text-slate-550 block font-semibold text-[10px] uppercase tracking-wider mb-2">
                        Entropy Length ({genLength} characters)
                      </span>
                      <input
                        type="range"
                        min="8"
                        max="64"
                        value={genLength}
                        onChange={(e) => setGenLength(Number(e.target.value))}
                        className="w-full h-1.5 bg-slate-950 rounded-lg appearance-none cursor-pointer"
                      />
                    </div>
                  ) : (
                    <div>
                      <span className="text-slate-555 block font-semibold text-[10px] uppercase tracking-wider mb-1.5">
                        Word Link Separator character
                      </span>
                      <input
                        type="text"
                        maxLength={2}
                        value={genSeparator}
                        onChange={(e) => setGenSeparator(e.target.value)}
                        className="w-full bg-slate-950 border border-slate-900 rounded px-2.5 py-1.5 text-slate-200 font-semibold outline-none focus:border-indigo-500"
                      />
                    </div>
                  )}
                </div>
              </div>

              {/* Cryptographics Switches checkboxes */}
              <div className="grid grid-cols-2 md:grid-cols-3 gap-3 mb-6 bg-slate-950/40 p-3.5 rounded-xl border border-slate-900 font-mono text-xs">
                <label className="flex items-center gap-2 cursor-pointer select-none text-slate-350 hover:text-white">
                  <input
                    type="checkbox"
                    checked={genUpper}
                    onChange={(e) => setGenUpper(e.target.checked)}
                    className="rounded border-slate-800 bg-slate-900 text-indigo-600 focus:ring-slate-950 w-4 h-4"
                  />
                  <span>Mixed Case</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer select-none text-slate-355 hover:text-white">
                  <input
                    type="checkbox"
                    checked={genNumbers}
                    onChange={(e) => setGenNumbers(e.target.checked)}
                    className="rounded border-slate-800 bg-slate-900 text-indigo-600 focus:ring-slate-950 w-4 h-4"
                  />
                  <span>Numeric Digits</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer select-none text-slate-360 hover:text-white">
                  <input
                    type="checkbox"
                    checked={genSymbols}
                    onChange={(e) => setGenSymbols(e.target.checked)}
                    className="rounded border-slate-800 bg-slate-900 text-indigo-600 focus:ring-slate-950 w-4 h-4"
                  />
                  <span>Special Symbols</span>
                </label>
              </div>

              {/* Trigger Generation Button */}
              <button
                type="button"
                onClick={handleGenerate}
                disabled={isGenerating}
                className="w-full bg-gradient-to-r from-indigo-600 to-indigo-700 hover:from-indigo-500 hover:to-indigo-600 text-white py-3 px-4 rounded-xl font-medium flex items-center justify-center gap-2 transition-all cursor-pointer shadow-lg shadow-indigo-900/25 active:scale-98 disabled:opacity-50"
              >
                {isGenerating ? (
                  <RefreshCw className="w-4 h-4 animate-spin" />
                ) : (
                  <Sparkles className="w-4 h-4" />
                )}
                {isGenerating ? "Consulting Entropy Pool..." : "Generate Strong Alternative"}
              </button>

              {/* Generated Result Board */}
              {generatedResult && (
                <div className="mt-5 space-y-4">
                  <div className="bg-slate-950 p-4 rounded-xl border border-slate-900">
                    <span className="text-[10px] text-slate-500 uppercase tracking-wider font-mono block mb-1">
                      Proposed Highly-Secure Yield
                    </span>
                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 font-mono">
                      <span className="text-emerald-400 font-bold select-all break-all text-base tracking-wide token">{generatedResult}</span>
                      <button
                        type="button"
                        onClick={() => usePasswordInAnalyzer(generatedResult)}
                        className="text-xs bg-slate-900 hover:bg-slate-800 border border-slate-850 px-3 py-1.5 rounded text-indigo-400 hover:text-indigo-300 font-semibold flex items-center justify-center gap-1 min-w-max transition-colors cursor-pointer"
                      >
                        <ArrowRight className="w-3.5 h-3.5" /> Analyze Strength
                      </button>
                    </div>
                  </div>

                  {/* Gemini memorability narrative visual box */}
                  {generatedStory && (
                    <div className="bg-indigo-950/20 border border-indigo-900/40 rounded-xl p-4 text-xs font-sans text-indigo-200">
                      <div className="flex items-center gap-1.5 font-semibold text-indigo-400 mb-1 font-mono">
                        <Sparkles className="w-3.5 h-3.5" /> MEMORABLE STORY GENERATED (BY GEMINI AI)
                      </div>
                      <p className="text-slate-300 italic">
                        "{generatedStory}"
                      </p>
                      <span className="block mt-2 text-[10px] text-indigo-550 font-mono">
                        Memory Hook Strategy: Visual connection strings bypass mental blocks associated with random character pools.
                      </span>
                    </div>
                  )}
                </div>
              )}

            </section>

          </div>

          {/* RIGHT 5 COLUMNS MATRIX PANEL */}
          <div className="lg:col-span-5 space-y-8">
            
            {/* PORTAL 3: Enterprise Simulation Dashboard with Local DB History prevent & Levenshtein */}
            <section id="enterprise-portal" className="bg-slate-900/60 backdrop-blur-md rounded-2xl border border-slate-800 p-6 shadow-xl relative">
              <div className="absolute top-0 right-0 w-32 h-32 bg-amber-500/5 rounded-full blur-2xl"></div>

              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                  <Server className="w-5 h-5 text-amber-500" />
                  <h2 className="text-lg font-semibold tracking-tight">Database Password-Reuse Simulator</h2>
                </div>
                <span className="text-xs text-amber-500 font-mono">Stateful DB</span>
              </div>

              <p className="text-slate-400 text-xs mb-4">
                Simulates real-world enterprise databases. Prevents user registration if passwords bypass criteria, matches previous passwords to prevent reuse, and runs Levenshtein checks to block near-similar patterns (e.g., Summer2025! to Summer2026!).
              </p>

              {/* Setup Policy Config Accordion inside portal */}
              <div className="bg-slate-950/80 p-3 rounded-xl border border-slate-900 mb-4 space-y-3 font-mono text-xs">
                <div className="text-slate-200 font-bold flex items-center justify-between border-b border-slate-900 pb-1.5">
                  <span>Enterpise Policy Rules Configuration</span>
                  <span className="text-[10px] text-amber-550">Active Guards</span>
                </div>
                
                <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-slate-400">
                  <div className="flex justify-between items-center">
                    <span>Min Characters:</span>
                    <input
                      type="number"
                      min="6"
                      max="32"
                      value={simPolicy.minLength}
                      onChange={(e) => setSimPolicy({ ...simPolicy, minLength: Number(e.target.value) })}
                      className="w-12 bg-slate-900 text-center text-amber-400 rounded py-0.5"
                    />
                  </div>
                  <div className="flex justify-between items-center">
                    <span>Prevent Reuse Last N:</span>
                    <input
                      type="number"
                      min="1"
                      max="10"
                      value={simPolicy.preventHistoryCount}
                      onChange={(e) => setSimPolicy({ ...simPolicy, preventHistoryCount: Number(e.target.value) })}
                      className="w-12 bg-slate-900 text-center text-amber-500 rounded py-0.5"
                    />
                  </div>
                  <div className="flex justify-between items-center col-span-2 border-t border-slate-900/50 pt-1.5">
                    <span>Max Similarity %:</span>
                    <div className="flex items-center gap-1.5">
                      <input
                        type="number"
                        min="20"
                        max="95"
                        value={simPolicy.maxSimilarityPercentage}
                        onChange={(e) => setSimPolicy({ ...simPolicy, maxSimilarityPercentage: Number(e.target.value) })}
                        className="w-12 bg-slate-900 text-center text-amber-400 rounded py-0.5"
                      />
                      <span>%</span>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-2 text-[10px] border-t border-slate-900/50 pt-1.5 text-slate-500 select-none">
                  <label className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      checked={simPolicy.requireUppercase}
                      onChange={(e) => setSimPolicy({ ...simPolicy, requireUppercase: e.target.checked })}
                      className="rounded bg-slate-900"
                    />
                    <span>Force Upper</span>
                  </label>
                  <label className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      checked={simPolicy.requireLowercase}
                      onChange={(e) => setSimPolicy({ ...simPolicy, requireLowercase: e.target.checked })}
                      className="rounded bg-slate-900"
                    />
                    <span>Force Lower</span>
                  </label>
                  <label className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      checked={simPolicy.requireNumbers}
                      onChange={(e) => setSimPolicy({ ...simPolicy, requireNumbers: e.target.checked })}
                      className="rounded bg-slate-900"
                    />
                    <span>Force Digits</span>
                  </label>
                  <label className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      checked={simPolicy.requireSymbols}
                      onChange={(e) => setSimPolicy({ ...simPolicy, requireSymbols: e.target.checked })}
                      className="rounded bg-slate-900"
                    />
                    <span>Force Symbols</span>
                  </label>
                </div>
              </div>

              {/* Simulation Actions */}
              <div className="space-y-3 font-mono text-xs">
                <div>
                  <label htmlFor="sim-username-input" className="block text-slate-500 mb-1">Simulated Account Username</label>
                  <div className="relative">
                    <input
                      id="sim-username-input"
                      type="text"
                      placeholder="e.g. secure_officer"
                      value={usernameInput}
                      onChange={(e) => setUsernameInput(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-900 rounded px-3 py-1.5 text-slate-200 outline-none focus:border-amber-500/50"
                    />
                    <span className="absolute right-3 top-1/2 -translate-y-1/2 text-[10px] text-slate-600"><User className="w-3.5 h-3.5 inline mr-1" />User</span>
                  </div>
                </div>

                <div>
                  <label htmlFor="sim-password-input" className="block text-slate-500 mb-1">Enter Proposed Password</label>
                  <input
                    id="sim-password-input"
                    type="password"
                    placeholder="Provide simulator password attempt"
                    value={simPassword}
                    onChange={(e) => setSimPassword(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-900 rounded px-3 py-1.5 text-slate-200 outline-none focus:border-amber-500/50 font-mono"
                  />
                </div>

                {/* Feedback blocks */}
                {registerSuccess && (
                  <div className="p-3 bg-emerald-950/20 border border-emerald-900/30 rounded text-emerald-300 text-xs">
                    {registerSuccess}
                  </div>
                )}
                {simError && (
                  <div className="p-2.5 bg-rose-950/20 border border-rose-900/30 rounded text-rose-350 text-xs text-left">
                    {simError}
                  </div>
                )}

                {/* CTA Simulation Matrix */}
                <div className="grid grid-cols-2 gap-3 pt-2">
                  <button
                    type="button"
                    onClick={handleRegisterMockUser}
                    className="bg-amber-600 hover:bg-amber-500 text-white py-2 rounded font-medium flex items-center justify-center gap-1 transition-all cursor-pointer shadow active:scale-97"
                    title="Initialize database profile with this initial password if it passes complexity checks."
                  >
                    <Plus className="w-3.5 h-3.5" /> Initialize Profile
                  </button>
                  <button
                    type="button"
                    onClick={handleUpdatePassword}
                    disabled={!simUser || simUser.username !== usernameInput.trim().toLowerCase()}
                    className="bg-slate-900 border border-amber-500/30 text-amber-400 hover:bg-slate-800 text-slate-200 py-2 rounded font-medium flex items-center justify-center gap-1 transition-all cursor-pointer active:scale-97 disabled:opacity-30 disabled:pointer-events-none"
                    title="Perform profile update. Checks past record hashes matches and runs Levenshtein similarity distance parameters."
                  >
                    <History className="w-3.5 h-3.5" /> Update Credential
                  </button>
                </div>
              </div>

              {/* Profile History DB State Tracker */}
              {simUser && simUser.username === usernameInput.trim().toLowerCase() && (
                <div className="mt-5 border-t border-slate-900 pt-4 font-mono text-xs">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-slate-400 font-bold">Simulated Secure Database Vault</span>
                    <span className="text-[10px] text-emerald-400 font-bold">SHA-256 HASH STORED</span>
                  </div>
                  <div className="space-y-2 max-h-40 overflow-y-auto pr-1">
                    {simUser.history.map((hist, idx) => (
                      <div key={idx} className="bg-slate-950 p-2.5 rounded border border-slate-900 space-y-1">
                        <div className="flex justify-between items-center text-[10px] text-slate-500">
                          <span>Revision {simUser.history.length - idx} (Index {idx + 1})</span>
                          <span>{new Date(hist.createdAt).toLocaleTimeString()}</span>
                        </div>
                        <div className="font-semibold text-slate-300 flex justify-between items-center">
                          <span>Plaintext: <span className="text-slate-100">{hist.plainTextPreview}</span></span>
                          <span className="text-[9px] px-1 bg-slate-900 text-slate-400 rounded border border-slate-800">{hist.algorithm}</span>
                        </div>
                        <div className="truncate text-[9px] text-slate-500" title={`Salt: ${hist.salt} | Hash: ${hist.hash}`}>
                          Salt: {hist.salt.slice(0, 8)}... | Hashed: {hist.hash.slice(0, 16)}...
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

            </section>

            {/* PORTAL 4: Hashing Sandbox & Stretching (Performance Metrics) */}
            <section id="hashing-sandbox" className="bg-slate-900/60 backdrop-blur-md rounded-2xl border border-slate-800 p-6 shadow-xl relative">
              <div className="absolute top-0 right-0 w-32 h-32 bg-blue-500/5 rounded-full blur-2xl"></div>

              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                  <Hash className="w-5 h-5 text-indigo-400" />
                  <h2 className="text-lg font-semibold tracking-tight">Hashing & Code Stretching Sandbox</h2>
                </div>
                <span className="text-xs text-indigo-400 font-mono">Live Lab</span>
              </div>

              <p className="text-slate-400 text-xs mb-4">
                Perform cryptographic tests directly in the Cloud Sandbox environment. Contrast lightning-fast SHA-256 hashes against CPU stretched hashes mimicking BCrypt iterations.
              </p>

              <div className="space-y-3 font-mono text-xs">
                {/* Inputs */}
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label htmlFor="hashing-sandbox-pwd-input" className="block text-slate-500 text-[10px] uppercase font-semibold mb-1">Payload String</label>
                    <input
                      id="hashing-sandbox-pwd-input"
                      type="text"
                      value={hashInput}
                      onChange={(e) => setHashInput(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-900 rounded px-2.5 py-1.5 text-slate-200 outline-none focus:border-indigo-500/50"
                    />
                  </div>
                  <div>
                    <label htmlFor="hashing-sandbox-salt-input" className="block text-slate-500 text-[10px] uppercase font-semibold mb-1">Generative Salt</label>
                    <input
                      id="hashing-sandbox-salt-input"
                      type="text"
                      value={hashSalt}
                      onChange={(e) => setHashSalt(e.target.value)}
                      className="w-full bg-slate-950 border border-slate-900 rounded px-2.5 py-1.5 text-slate-200 outline-none focus:border-indigo-500/50"
                    />
                  </div>
                </div>

                {/* Work factor */}
                <div>
                  <div className="flex justify-between items-center text-[10px] mb-1">
                    <span className="text-slate-500 uppercase font-semibold">Key Stretch Work Factor: 2<sup>{hashWorkFactor}</sup></span>
                    <span className="text-indigo-400 font-semibold">{Math.pow(2, hashWorkFactor) * 1000} core iterations</span>
                  </div>
                  <input
                    type="range"
                    min="4"
                    max="11"
                    value={hashWorkFactor}
                    onChange={(e) => setHashWorkFactor(Number(e.target.value))}
                    className="w-full h-1.5 bg-slate-950 rounded-lg appearance-none cursor-pointer text-indigo-600"
                  />
                </div>

                <button
                  type="button"
                  onClick={runHashingSandbox}
                  disabled={isHashing}
                  className="w-full bg-slate-950 hover:bg-slate-900 border border-indigo-500/40 text-indigo-400 py-2.5 rounded font-medium flex items-center justify-center gap-1.5 transition-colors cursor-pointer active:scale-98 disabled:opacity-50"
                >
                  {isHashing ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Zap className="w-3.5 h-3.5" />}
                  {isHashing ? "Computing Complex Arrays..." : "Simulate CPU Hashing Speed"}
                </button>

                {/* Performance table compared */}
                {hashResult && (
                  <div className="space-y-3.5 mt-4 pt-4 border-t border-slate-900">
                    <div className="grid grid-cols-2 gap-4">
                      
                      {/* FAST */}
                      <div className="bg-slate-950 p-2.5 rounded border border-slate-900 flex flex-col justify-between">
                        <div className="text-[9px] text-slate-500 uppercase tracking-widest font-semibold flex items-center gap-1">
                          <Check className="w-2.5 h-2.5 text-emerald-400" /> Fast SHA256 (Simple)
                        </div>
                        <div className="text-lg font-bold text-emerald-400 mt-1">{hashResult.fastComputeTimeMs} ms</div>
                        <div className="truncate text-[8px] text-slate-600 mt-1 select-all" title={hashResult.fastHash}>
                          Hash: {hashResult.fastHash}
                        </div>
                      </div>

                      {/* SLOW */}
                      <div className="bg-slate-950 p-2.5 rounded border border-slate-900 flex flex-col justify-between border-dashed border-indigo-500/30">
                        <div className="text-[9px] text-slate-500 uppercase tracking-widest font-semibold flex items-center gap-1">
                          <Clock className="w-2.5 h-2.5 text-indigo-400" /> Key Stretching (Stretched)
                        </div>
                        <div className="text-lg font-bold text-indigo-400 mt-1">{hashResult.slowComputeTimeMs} ms</div>
                        <div className="truncate text-[8px] text-slate-600 mt-1 select-all" title={hashResult.slowHash}>
                          Hash: {hashResult.slowHash}
                        </div>
                      </div>

                    </div>
                    
                    <div className="bg-slate-950/40 p-3 rounded-lg border border-slate-900 text-[11px] font-sans text-slate-400 leading-relaxed">
                      <div className="flex items-center gap-1 font-semibold text-slate-300 font-mono text-[10px] mb-1">
                        <Info className="w-3 h-3 text-indigo-400" /> EXPERIMENT LAB INSIGHTS
                      </div>
                      {hashResult.theory}
                    </div>
                  </div>
                )}

              </div>
            </section>

          </div>

        </main>

        {/* BOTTOM METRICS AND EDUCATION SECTION */}
        <section id="educational-matrix" className="mt-12 bg-slate-900/40 backdrop-blur-md rounded-2xl border border-slate-850 p-6 shadow-xl">
          <div className="flex items-center gap-2 mb-6">
            <BookOpen className="w-5 h-5 text-emerald-400" />
            <h2 className="text-lg font-semibold tracking-tight">Cryptographic Concepts & Cyberdefense Education</h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-12 gap-6">
            
            {/* Concept list links on left */}
            <div className="md:col-span-4 space-y-2">
              {CONCEPTS.map((concept) => (
                <button
                  key={concept.id}
                  type="button"
                  onClick={() => setCurrentConcept(concept.id)}
                  className={`w-full text-left p-3.5 rounded-xl border transition-all cursor-pointer block ${
                    currentConcept === concept.id
                      ? "bg-emerald-500/5 border-emerald-500/30 text-white"
                      : "bg-transparent border-slate-900 text-slate-400 hover:border-slate-800 hover:text-slate-200"
                  }`}
                >
                  <div className="font-semibold text-sm">{concept.title}</div>
                  <div className="text-xs text-slate-500 line-clamp-1 mt-0.5">{concept.summary}</div>
                </button>
              ))}
            </div>

            {/* Markdown Display Panel */}
            <div className="md:col-span-8 bg-slate-950/90 rounded-xl border border-slate-900 p-5 font-sans leading-relaxed text-slate-300 text-xs sm:text-sm">
              {(() => {
                const active = CONCEPTS.find(c => c.id === currentConcept);
                if (!active) return null;
                return (
                  <div className="space-y-3">
                    <h3 className="text-base font-bold text-white border-b border-slate-900 pb-2">{active.title}</h3>
                    <div className="whitespace-pre-line text-slate-350 leading-relaxed font-sans text-xs">
                      {active.fullMarkdown}
                    </div>
                  </div>
                );
              })()}
            </div>

          </div>
        </section>

        {/* Humble and Beautiful Footer */}
        <footer className="mt-12 text-center text-slate-600 text-xs font-mono border-t border-slate-900 pt-6">
          <p>Password Strength Analyzer & Cryptography Lab — Simulated in memory & sandbox contexts.</p>
          <p className="mt-1 text-slate-700">Adhering strictly to NIST SP 800-63B guidelines and offline entropy benchmarks.</p>
        </footer>

      </div>
    </div>
  );
}
