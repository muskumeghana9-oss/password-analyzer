/**
 * Shared Type Definitions for Password Strength Analyzer
 */

export interface CharacterSetBreakdown {
  lowercase: number;
  uppercase: number;
  numbers: number;
  symbols: number;
  uniques: number;
}

export interface CrackTimes {
  throttledOnline: string;   // e.g. 100 attempts/min
  unthrottledOnline: string; // e.g. 10,000 attempts/sec
  offlineBruteForce: string; // e.g. 100 billion attempts/sec (high-end GPU)
}

export interface PasswordAnalysis {
  password: string;
  score: number;             // 0 to 100
  rating: 'Very Weak' | 'Weak' | 'Medium' | 'Strong' | 'Highly Secure';
  length: number;
  entropy: number;           // Standard Shannon/Information Entropy
  characterPoolSize: number; // Potential characters based on characters used
  breakdown: CharacterSetBreakdown;
  warnings: string[];
  suggestions: string[];
  isCommon: boolean;         // found in common/dictionary list
  crackTimes: CrackTimes;
  levenshteinResult?: {
    maxSimilarity: number;
    violatedIndex?: number;
    description?: string;
  };
}

export interface SecurityPolicy {
  minLength: number;
  requireUppercase: boolean;
  requireLowercase: boolean;
  requireNumbers: boolean;
  requireSymbols: boolean;
  preventHistoryCount: number; // Prevent reuse of last N passwords
  maxSimilarityPercentage: number; // Preventing passwords too similar to previous ones (Levenshtein)
}

export interface MockUserPassword {
  hash: string;
  salt: string;
  algorithm: string;
  plainTextPreview: string; // Stored only for showing the user what was saved
  createdAt: string;
}

export interface MockUserProfile {
  username: string;
  history: MockUserPassword[];
}

export interface CryptographyConcept {
  id: string;
  title: string;
  summary: string;
  fullMarkdown: string;
}
