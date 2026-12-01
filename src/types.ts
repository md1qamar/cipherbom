export type RiskTier = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'SAFE';

export type QuantumExposure =
  | 'BROKEN_CLASSICAL'
  | 'SHOR_VULNERABLE_KEX'
  | 'SHOR_VULNERABLE_SIG'
  | 'LATTICE_EXPOSED'
  | 'NON_AGILE'
  | 'HYBRID_AGILE'
  | 'QUANTUM_SAFE';

export type HndlUrgency = 'IMMEDIATE' | 'HIGH' | 'MODERATE' | 'LOW' | 'NONE';

export type CryptoCategory =
  | 'hash'
  | 'cipher'
  | 'mac'
  | 'kdf'
  | 'signature'
  | 'key-exchange'
  | 'asymmetric'
  | 'prng'
  | 'certificate'
  | 'private-key'
  | 'tls-config'
  | 'jwt'
  | 'dependency';

export type SourceKind =
  | 'ast-ts'
  | 'python'
  | 'go'
  | 'asn1-pem'
  | 'jwk'
  | 'ssh'
  | 'tls-config'
  | 'dependency';

export type AssetType =
  | 'algorithm'
  | 'certificate'
  | 'related-crypto-material'
  | 'protocol';

export type OutputFormat = 'pretty' | 'json' | 'cbom' | 'sarif' | 'markdown';

export type FailOnPolicy =
  | 'critical'
  | 'high'
  | 'medium'
  | 'broken'
  | 'shor-kex'
  | 'lattice'
  | 'none';

export interface CryptoFinding {
  id: string;
  ruleId: string;
  algorithm: string;
  primitive: string;
  oid?: string;
  keySizeBits?: number;
  mode?: string;
  padding?: string;
  category: CryptoCategory;
  risk: RiskTier;
  quantumExposure: QuantumExposure;
  hndlUrgency: HndlUrgency;
  agilityIssue: boolean;
  file: string;
  line: number;
  column?: number;
  snippet?: string;
  evidence: string;
  remediation: string;
  sourceKind: SourceKind;
  assetType: AssetType;
}

export interface AgilityBreakdown {
  base: number;
  brokenPenalty: number;
  shorKexPenalty: number;
  shorSigPenalty: number;
  latticePenalty: number;
  agilityPenalty: number;
  secretKeyPenalty: number;
}

export interface ScanSummary {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  breakdown: AgilityBreakdown;
  totalFindings: number;
  countsByRisk: Record<RiskTier, number>;
  countsByExposure: Record<QuantumExposure, number>;
  uniqueAlgorithms: string[];
  agilityProvidersDetected: number;
  hardcodedCallsDetected: number;
}

export interface CipherbomConfig {
  failOn: FailOnPolicy;
  minScore: number;
  requireHybrid: boolean;
  ignoreTests: boolean;
  ignorePaths: string[];
  ignoreRules: string[];
}

export interface CipherbomReport {
  tool: 'cipherbom';
  version: string;
  scannedAt: string;
  rootDir: string;
  filesScanned: number;
  findings: CryptoFinding[];
  summary: ScanSummary;
  verdict: 'PASS' | 'WARN' | 'FAIL';
  gateReasons: string[];
}

export interface CbomComponent {
  type: 'cryptographic-asset';
  'bom-ref': string;
  name: string;
  version?: string;
  cryptoProperties: {
    assetType: AssetType;
    oid?: string;
    algorithmProperties?: {
      primitive: string;
      parameterSetIdentifier?: string;
      mode?: string;
      padding?: string;
      classicalSecurityLevel?: number;
      nistQuantumSecurityLevel?: number;
    };
    certificateProperties?: {
      subjectName?: string;
      issuerName?: string;
      signatureAlgorithmRef?: string;
      subjectPublicKeyRef?: string;
    };
    relatedCryptoMaterialProperties?: {
      type: 'private-key' | 'public-key' | 'secret-key' | 'key';
      size?: number;
      format?: string;
      algorithmRef?: string;
    };
    protocolProperties?: {
      type: 'tls';
      version?: string;
      cipherSuites?: Array<{ name: string }>;
    };
  };
  evidence?: {
    occurrences: Array<{
      location: string;
      line: number;
      additionalContext?: string;
    }>;
  };
  properties: Array<{ name: string; value: string }>;
}

export interface CycloneDxCbom {
  $schema: string;
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: {
      components: Array<{
        type: 'application';
        name: string;
        version: string;
      }>;
    };
    component: {
      type: 'application';
      name: string;
      'bom-ref': string;
    };
    properties: Array<{ name: string; value: string }>;
  };
  components: CbomComponent[];
}

export interface CbomDiffEntry {
  key: string;
  algorithm: string;
  risk: string;
  quantumExposure: string;
  location: string;
  line: number;
}

export interface CbomDiffResult {
  baselineCount: number;
  targetCount: number;
  added: CbomDiffEntry[];
  removed: CbomDiffEntry[];
  unchangedCount: number;
  regressions: CbomDiffEntry[];
  scoreDelta: number | null;
  verdict: 'PASS' | 'FAIL';
  reasons: string[];
}
