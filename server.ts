import express from "express";
import path from "path";
import crypto from "crypto";
import dotenv from "dotenv";
import { createServer as createViteServer } from "vite";
import { GoogleGenAI } from "@google/genai";
import { PasswordAnalysis, SecurityPolicy, MockUserProfile, MockUserPassword, CrackTimes } from "./src/types.js";

// Load environment variables
dotenv.config();

const app = express();
const PORT = 3000;

app.use(express.json());

// List of common/compromised passwords for verification
const COMMON_PASSWORDS = new Set([
  "123456", "password", "123456789", "12345678", "12345", "qwerty", "1234567", "password123", "111111", "admin", 
  "letmein", "letmein1", "google", "welcome", "dragon", "baseball", "iloveyou", "football", "shadow", "mustang", 
  "monkey", "charlie", "killer", "michelle", "ginger", "harley", "jessica", "jackson", "hunter", "princess", 
  "michael", "olivia", "william", "matthew", "andrew", "nicholas", "benjamin", "strength", "password123!", 
  "p@ssword", "p@ssword1!", "123456!", "qwertyuiop", "iloveyou1", "sunshine", "football1", "monkey1", "charlie1",
  "123123", "11111111", "1234567890", "987654321", "computer", "keyboard", "secret", "guest", "root", "login"
]);

// Clear list of 100 safe nouns/adjectives for Diceware generation
const WORD_LIST = [
  "apple", "banana", "cherry", "orange", "grape", "melon", "koala", "panda",
  "tiger", "lion", "falcon", "forest", "desert", "ocean", "river", "mountain",
  "valley", "castle", "knight", "dragon", "shield", "sword", "crown", "wizard",
  "planet", "galaxy", "rocket", "comet", "nebula", "meteor", "anchor", "compass",
  "voyage", "sailor", "harbor", "island", "beacon", "sunset", "sunrise", "shadow",
  "candle", "lantern", "timber", "silver", "golden", "copper", "bronze", "marble",
  "crystal", "diamond", "autumn", "winter", "spring", "summer", "breeze", "thunder",
  "lightning", "whisper", "echo", "mirage", "horizon", "canvas", "sketch", "mosaic",
  "puzzle", "journey", "safari", "summit", "bridge", "tunnel", "temple",
  "pyramid", "gecko", "clover", "feather", "guitar", "violin", "trumpet",
  "pebble", "canyon", "tundra", "glacier", "prairie", "savanna", "monsoon",
  "avalanche", "cyclone", "mammoth", "dolphin", "penguin", "octopus", "squirrel",
  "sparrow", "phoenix", "badger", "locust", "critter", "willow", "redwood"
];

// Initialize Gemini Client safely
let ai: GoogleGenAI | null = null;
const geminiKey = process.env.GEMINI_API_KEY;

if (geminiKey && geminiKey !== "MY_GEMINI_API_KEY") {
  try {
    ai = new GoogleGenAI({
      apiKey: geminiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        }
      }
    });
    console.log("Gemini client initialized successfully.");
  } catch (err) {
    console.error("Failed to initialize Gemini Client:", err);
  }
} else {
  console.log("No valid GEMINI_API_KEY environment variable found. Gemini AI features will gracefully fall back to local generators.");
}

// In-Memory Simulation Database
const USER_PROFILES = new Map<string, MockUserProfile>();

// Helper for Levenshtein Distance calculation
function getLevenshteinDistance(a: string, b: string): number {
  const matrix: number[][] = [];
  for (let i = 0; i <= b.length; i++) {
    matrix[i] = [i];
  }
  for (let j = 0; j <= a.length; j++) {
    matrix[0][j] = j;
  }
  for (let i = 1; i <= b.length; i++) {
    for (let j = 1; j <= a.length; j++) {
      if (b.charAt(i - 1) === a.charAt(j - 1)) {
        matrix[i][j] = matrix[i - 1][j - 1];
      } else {
        matrix[i][j] = Math.min(
          matrix[i - 1][j - 1] + 1, // substitution
          matrix[i][j - 1] + 1,     // insertion
          matrix[i - 1][j] + 1      // deletion
        );
      }
    }
  }
  return matrix[b.length][a.length];
}

// Calculate Shannon entropy on character frequency distribution
function calculateShannonEntropy(password: string): number {
  if (!password) return 0;
  const frequencies: { [key: string]: number } = {};
  for (const char of password) {
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  const length = password.length;
  let entropy = 0;
  for (const char in frequencies) {
    const p = frequencies[char] / length;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

// Calculate the brute-force time-to-crack metrics
function calculateCrackTimes(length: number, poolSize: number): CrackTimes {
  if (length === 0 || poolSize === 0) {
    return {
      throttledOnline: "Instant",
      unthrottledOnline: "Instant",
      offlineBruteForce: "Instant"
    };
  }

  // Total possible combinations: R^L
  let combinations = Math.pow(poolSize, length);
  if (!isFinite(combinations)) {
    combinations = Number.MAX_VALUE;
  }

  // Rates
  const rateThrottled = 1.66; // 100 attempts / 60 sec = ~1.66 attempts per second
  const rateUnthrottled = 10000; // 10,000 attempts per second (standard web API limit limit/guess)
  const rateOffline = 1e11; // 100 Billion attempts per second (High-end GPU array)

  return {
    throttledOnline: formatDuration(combinations / rateThrottled),
    unthrottledOnline: formatDuration(combinations / rateUnthrottled),
    offlineBruteForce: formatDuration(combinations / rateOffline)
  };
}

function formatDuration(seconds: number): string {
  if (seconds < 1) return "Instant";
  if (!isFinite(seconds)) return "Centuries";

  const mins = seconds / 60;
  if (mins < 1) return `${Math.round(seconds)} seconds`;
  
  const hours = mins / 60;
  if (hours < 1) return `${Math.round(mins)} minutes`;

  const days = hours / 24;
  if (days < 1) return `${Math.round(hours)} hours`;

  const years = days / 365;
  if (years < 1) return `${Math.round(days)} days`;

  const centuries = years / 100;
  if (centuries < 1) return `${Math.round(years)} years`;
  if (centuries < 1000) return `${Math.round(centuries)} centuries`;

  return "Trillions of years";
}

// Password Strength Analysis Function
function analyzePassword(password: string): PasswordAnalysis {
  const len = password.length;
  const isCommon = COMMON_PASSWORDS.has(password.toLowerCase());

  // Set up character detection rules
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasNumber = /[0-9]/.test(password);
  const hasSpecial = /[^A-Z0-9a-z]/.test(password);

  const breakdown = {
    lowercase: (password.match(/[a-z]/g) || []).length,
    uppercase: (password.match(/[A-Z]/g) || []).length,
    numbers: (password.match(/[0-9]/g) || []).length,
    symbols: (password.match(/[^A-Z0-9a-z]/g) || []).length,
    uniques: new Set(password).size,
  };

  // Pools
  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasNumber) poolSize += 10;
  if (hasSpecial) poolSize += 32;
  if (poolSize === 0 && len > 0) poolSize = 256; // Fallback for raw character codes

  // Calculate Entropy (H = L * log2(R))
  const poolEntropy = len === 0 ? 0 : Number((len * Math.log2(poolSize)).toFixed(1));

  const warnings: string[] = [];
  const suggestions: string[] = [];

  // Rules & Warnings logic
  if (isCommon) {
    warnings.push("This password is exceptionally common and heavily targets known dictionaries!");
    suggestions.push("Immediately change this password; do not use general words.");
  }

  if (len > 0) {
    if (len < 8) {
      warnings.push("Extremely short password length.");
      suggestions.push("Increase the length to at least 12-16 characters.");
    } else if (len < 12) {
      warnings.push("Slightly short length. Brute-force attacks are increasingly practical.");
      suggestions.push("Adding 4 more characters exponentially increases resilience.");
    }

    const charTypesCount = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasNumber ? 1 : 0) + (hasSpecial ? 1 : 0);
    if (charTypesCount < 3) {
      warnings.push("Lacks character diversity (e.g. only letters).");
      suggestions.push("Mix in uppercase letters, numbers, and symbols to maximize character entropy.");
    }

    // Keyboard patterns checks (e.g., qwerty, qaz, asdf)
    if (/qwerty|asdfg|zxcvb|12345/i.test(password)) {
      warnings.push("Contains common sequential keyboard patterns.");
      suggestions.push("Avoid linear sequences of adjacent keys.");
    }

    // Repeated characters checks (e.g. aaaa, 1111)
    if (/(.)\1{3,}/.test(password)) {
      warnings.push("Contains repeating strings of identical characters.");
      suggestions.push("Remove consecutive repetitions of the same letters.");
    }

    // Predictable endings (e.g. Summer2023!, Charlie123!)
    if (/[a-zA-Z]+[0-9]{3,4}[!@#$%^&*()_+]$/.test(password)) {
      warnings.push("Follows highly predictable pattern matching: 'Letters + Year + Symbol'.");
      suggestions.push("Shuffle numbers and symbols into the main body of your words rather than attaching at the tail.");
    }
  }

  // Calculate an overall, highly sophisticated visual score (0 to 100)
  let score = 0;
  if (len > 0 && !isCommon) {
    // Base score is length-dependent (up to 40 pts)
    score += Math.min(len * 3, 45); 

    // Diversity bonus (up to 25 pts)
    const typesCount = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasNumber ? 1 : 0) + (hasSpecial ? 1 : 0);
    score += (typesCount * 6);

    // Uniqueness ratio bonus (up to 20 pts)
    const uniqueRatio = breakdown.uniques / len;
    score += Math.round(uniqueRatio * 20);

    // Entropy-dependent bonus
    if (poolEntropy > 60) score += 10;
    if (poolEntropy > 85) score += 5;

    // Penalty for warning triggers
    score -= (warnings.length * 5);
    score = Math.max(0, Math.min(100, score));
  } else if (isCommon) {
    score = 5; // Flat score for blacklisted terms
  }

  // Ratings
  let rating: 'Very Weak' | 'Weak' | 'Medium' | 'Strong' | 'Highly Secure' = 'Very Weak';
  if (score >= 85) rating = 'Highly Secure';
  else if (score >= 65) rating = 'Strong';
  else if (score >= 45) rating = 'Medium';
  else if (score >= 25) rating = 'Weak';

  const crackTimes = calculateCrackTimes(len, poolSize);

  return {
    password,
    score,
    rating,
    length: len,
    entropy: poolEntropy,
    characterPoolSize: poolSize,
    breakdown,
    warnings,
    suggestions: suggestions.length > 0 ? suggestions : ["Your password structure looks highly secure! Ensure it does not relate directly to your name/birthdate."],
    isCommon,
    crackTimes
  };
}

// REST APIs
// 1. Password Analyzer Endpoint
app.post("/api/analyze", (req, res) => {
  const { password } = req.body;
  if (typeof password !== "string") {
    return res.status(400).json({ error: "Password must be a string." });
  }
  const result = analyzePassword(password);
  res.json(result);
});

// 2. Mnemonic Passphrase or Alternatives Generator
app.post("/api/suggest", async (req, res) => {
  const { type, length, includeUppercase, includeNumbers, includeSymbols, separator } = req.body;

  if (type === "diceware") {
    // Pick unique index words from our safe library
    const tempWords: string[] = [];
    const sep = separator || "-";
    for (let i = 0; i < 4; i++) {
       const w = WORD_LIST[Math.floor(Math.random() * WORD_LIST.length)];
       tempWords.push(w);
    }

    let modifiedWords = [...tempWords];
    if (includeUppercase) {
      modifiedWords = modifiedWords.map((w, idx) => idx === 0 || idx === 2 ? w.charAt(0).toUpperCase() + w.slice(1) : w);
    }
    if (includeNumbers) {
      modifiedWords[modifiedWords.length - 1] = modifiedWords[modifiedWords.length - 1] + Math.floor(Math.random() * 90 + 10);
    }
    if (includeSymbols) {
      modifiedWords[Math.floor(modifiedWords.length / 2)] += "!";
    }

    const passphrase = modifiedWords.join(sep);

    // Dynamic Gemini integration to build a funny story visualization
    let story: string | null = null;
    if (ai) {
      try {
        const prompt = `Create an extremely brief (one sentence), memorable, and clever visual story that incorporates these 4 words: "${tempWords.join(', ')}". The story must help someone visualize and remember these words. Do not prefix or suffix the response with markdown format or labels, just output the sentence.`;
        const response = await ai.models.generateContent({
          model: "gemini-3.5-flash",
          contents: prompt,
        });
        story = response.text?.trim() || null;
      } catch (err) {
        console.warn("Gemini prompt encountered an issue, falling back:", err);
      }
    }

    return res.json({
      password: passphrase,
      words: tempWords,
      story: story,
      isAiGuided: !!story
    });
  } else {
    // Generate traditional high-entropy random password
    const lowerChars = "abcdefghijklmnopqrstuvwxyz";
    const upperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const numberChars = "0123456789";
    const symbolChars = "!@#$%^&*()_+-=[]{}|;:',.<>/?";

    let combinedPool = lowerChars;
    if (includeUppercase) combinedPool += upperChars;
    if (includeNumbers) combinedPool += numberChars;
    if (includeSymbols) combinedPool += symbolChars;

    const len = Number(length) || 16;
    let generated = "";
    
    // Ensure at least one of each requested type to prevent random misses
    if (includeUppercase) generated += upperChars[Math.floor(Math.random() * upperChars.length)];
    if (includeNumbers) generated += numberChars[Math.floor(Math.random() * numberChars.length)];
    if (includeSymbols) generated += symbolChars[Math.floor(Math.random() * symbolChars.length)];

    while (generated.length < len) {
      generated += combinedPool[Math.floor(Math.random() * combinedPool.length)];
    }

    // Shuffle characters
    const shuffled = generated.split('').sort(() => 0.5 - Math.random()).join('');

    return res.json({
      password: shuffled,
      story: null,
      isAiGuided: false
    });
  }
});

// 3. User History Simulator & Password Policy Portal
app.post("/api/user/register", (req, res) => {
  const { username, password, policy } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: "Username and password are required parameters." });
  }

  const cleanUser = username.trim().toLowerCase();
  
  // Validate standard parameters against the standard policy inputs
  const minLen = policy?.minLength || 8;
  const requireUpper = !!policy?.requireUppercase;
  const requireLower = !!policy?.requireLowercase;
  const requireNum = !!policy?.requireNumbers;
  const requireSym = !!policy?.requireSymbols;

  if (password.length < minLen) {
    return res.status(400).json({ error: `Password breaks complexity policy: Must be at least ${minLen} characters.` });
  }
  if (requireUpper && !/[A-Z]/.test(password)) {
    return res.status(400).json({ error: "Password breaks complexity policy: Missing uppercase character." });
  }
  if (requireLower && !/[a-z]/.test(password)) {
    return res.status(400).json({ error: "Password breaks complexity policy: Missing lowercase character." });
  }
  if (requireNum && !/[0-9]/.test(password)) {
    return res.status(400).json({ error: "Password breaks complexity policy: Missing numerical characters." });
  }
  if (requireSym && !/[^A-Z0-9a-z]/.test(password)) {
    return res.status(400).json({ error: "Password breaks complexity policy: Missing symbol character." });
  }

  const salt = crypto.randomBytes(16).toString("hex");
  const hashed = crypto.createHmac("sha256", salt).update(password).digest("hex");

  const newHist: MockUserPassword = {
    hash: hashed,
    salt,
    algorithm: "HMAC-SHA256",
    plainTextPreview: password,
    createdAt: new Date().toISOString()
  };

  USER_PROFILES.set(cleanUser, {
    username: cleanUser,
    history: [newHist]
  });

  res.json({ success: true, profile: USER_PROFILES.get(cleanUser) });
});

app.post("/api/user/profile", (req, res) => {
  const { username } = req.body;
  if (!username) return res.status(400).json({ error: "Username required" });

  const cleanUser = username.trim().toLowerCase();
  const profile = USER_PROFILES.get(cleanUser);
  if (!profile) {
    return res.status(404).json({ error: "Profile not found. Register this mock user to begin simulation!" });
  }
  res.json(profile);
});

app.post("/api/user/update-password", (req, res) => {
  const { username, newPassword, policy } = req.body;
  if (!username || !newPassword) {
    return res.status(400).json({ error: "Username and new password are required." });
  }

  const cleanUser = username.trim().toLowerCase();
  const profile = USER_PROFILES.get(cleanUser);
  if (!profile) {
    return res.status(404).json({ error: "Simulated username not registered." });
  }

  const minLen = policy?.minLength || 8;
  const requireUpper = !!policy?.requireUppercase;
  const requireLower = !!policy?.requireLowercase;
  const requireNum = !!policy?.requireNumbers;
  const requireSym = !!policy?.requireSymbols;
  const preventCount = Number(policy?.preventHistoryCount) || 5;
  const maxSimilarity = Number(policy?.maxSimilarityPercentage) || 80;

  // 1. Check basic complexity
  if (newPassword.length < minLen) {
    return res.status(400).json({ error: `Policy Rejected: Must be at least ${minLen} characters.` });
  }
  if (requireUpper && !/[A-Z]/.test(newPassword)) {
    return res.status(400).json({ error: "Policy Rejected: Lacks uppercase character." });
  }
  if (requireLower && !/[a-z]/.test(newPassword)) {
    return res.status(400).json({ error: "Policy Rejected: Lacks lowercase character." });
  }
  if (requireNum && !/[0-9]/.test(newPassword)) {
    return res.status(400).json({ error: "Policy Rejected: Lacks digit characters." });
  }
  if (requireSym && !/[^A-Z0-9a-z]/.test(newPassword)) {
    return res.status(400).json({ error: "Policy Rejected: Lacks special symbol character." });
  }

  // 2. Check History list (simulation of database matching)
  const historyToCheck = profile.history.slice(0, preventCount);
  
  // Exact checks
  for (let idx = 0; idx < historyToCheck.length; idx++) {
    const historical = historyToCheck[idx];
    
    // Simulate comparing new password hash
    const testHash = crypto.createHmac("sha256", historical.salt).update(newPassword).digest("hex");
    if (testHash === historical.hash) {
      return res.status(400).json({ 
        error: `Database History Blockage: Cannot reuse previous passwords! This matches your password used at ${new Date(historical.createdAt).toLocaleTimeString()} (Index ${idx + 1} of last ${preventCount} passwords).` 
      });
    }

    // Levenshtein / Similarity Check (to prevent simple incrementations like Summer2025! -> Summer2026!)
    const pastPlain = historical.plainTextPreview;
    const distance = getLevenshteinDistance(newPassword, pastPlain);
    const maxLen = Math.max(newPassword.length, pastPlain.length);
    const similarity = maxLen === 0 ? 100 : Math.round((1 - distance / maxLen) * 100);

    if (similarity >= maxSimilarity) {
      return res.status(400).json({
        error: `Database Similarity Blockage: Your proposed password is ${similarity}% similar to a recent past password ('${pastPlain}'). The enterprise policy blocks similarity above ${maxSimilarity}% to prevent simple pattern shifting (Levenshtein Distance: ${distance}).`
      });
    }
  }

  // Success, append new password to head of history
  const salt = crypto.randomBytes(16).toString("hex");
  const hashed = crypto.createHmac("sha256", salt).update(newPassword).digest("hex");

  const newHist: MockUserPassword = {
    hash: hashed,
    salt,
    algorithm: "HMAC-SHA256",
    plainTextPreview: newPassword,
    createdAt: new Date().toISOString()
  };

  profile.history.unshift(newHist);
  res.json({ success: true, profile });
});

// 4. Hashing Sandbox API (calculates fast SHA-256 and simulates slow hashing)
app.post("/api/crypto/hash", async (req, res) => {
  const { inputString, salt, workFactor } = req.body;
  if (typeof inputString !== "string") {
    return res.status(400).json({ error: "Input text must be a valid string." });
  }

  const customSalt = salt || "crypto-sandbox-salt-123";
  const factor = Math.min(12, Math.max(4, Number(workFactor) || 5)); // cap work factor safely

  // Direct fast SHA-256
  const shaStart = process.hrtime();
  const shaHash = crypto.createHash("sha256").update(inputString + customSalt).digest("hex");
  const shaDiff = process.hrtime(shaStart);
  const shaMs = Number(((shaDiff[0] * 1e9 + shaDiff[1]) / 1e6).toFixed(4));

  // Simulate slow cryptographic stretching function (similar to bcrypt or PBKDF2)
  // We'll perform standard hashing in a loop proportional to the work factor, maintaining server safety
  const slowIterations = Math.pow(2, factor) * 1000;
  
  const slowStart = process.hrtime();
  
  // Stretch loop
  let tempHash = inputString + customSalt;
  for (let i = 0; i < slowIterations; i++) {
    tempHash = crypto.createHash("sha256").update(tempHash + i).digest("hex");
  }

  const slowDiff = process.hrtime(slowStart);
  const slowMs = Number(((slowDiff[0] * 1e9 + slowDiff[1]) / 1e6).toFixed(2));

  res.json({
    fastHash: shaHash,
    fastComputeTimeMs: shaMs,
    slowHash: tempHash,
    slowIterations,
    slowComputeTimeMs: slowMs,
    theory: `SHA-256 is built for maximum velocity, hashing millions of strings per second on a simple system. Bcrypt and PBKDF2 integrate an intentional 'Key Stretching' factor (revolving around iterated loops) to deliberately slow hardware computing down — neutralising parallelized high-powered attack speeds.`
  });
});

// Mount Vite middleware & start server
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server starting on port ${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server of cryptographic sandbox:", err);
});
