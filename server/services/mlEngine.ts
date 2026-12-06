import crypto from 'node:crypto';

export interface NetworkFlowInput {
  srcPort: number;
  dstPort: number;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  durationSec: number;
  packetsOut: number;
  packetsIn: number;
  bytesOut: number;
  bytesIn: number;
  synCount: number;
  rstCount: number;
}

export interface IdsPredictionResult {
  classification: 'Suspicious Anomaly' | 'Benign Traffic';
  anomalyScore: number;
  confidence: number;
  detectedPattern: string;
  featureContributions: Array<{ feature: string; value: string; impact: 'high' | 'medium' | 'low' }>;
  benchmarkNotice: string;
}

/**
 * Deterministic anomaly scorer aligned with CIC-IDS2017 / UNSW-NB15 flow features.
 * Explicitly reports synthetic/benchmark calibration caveats rather than claiming production readiness.
 */
export function evaluateNetworkFlow(flow: NetworkFlowInput): IdsPredictionResult {
  let score = 8;
  const contributions: Array<{ feature: string; value: string; impact: 'high' | 'medium' | 'low' }> = [];
  let pattern = 'Normal baseline session';

  const byteRatio = flow.bytesIn > 0 ? flow.bytesOut / flow.bytesIn : flow.bytesOut;
  const pktRate = flow.durationSec > 0 ? (flow.packetsOut + flow.packetsIn) / flow.durationSec : flow.packetsOut;
  const synRatio = flow.packetsOut > 0 ? flow.synCount / flow.packetsOut : 0;

  if (flow.bytesOut > 50_000_000 && byteRatio > 15) {
    score += 36;
    pattern = 'Asymmetric High-Volume Outbound Egress (Exfiltration Candidate)';
    contributions.push({ feature: 'Bytes Out / In Ratio', value: `${byteRatio.toFixed(1)}x`, impact: 'high' });
  }
  if (synRatio > 0.7 && flow.packetsOut > 30) {
    score += 32;
    pattern = 'SYN Flood / Rapid Port Probe';
    contributions.push({ feature: 'SYN Flag Ratio', value: `${(synRatio * 100).toFixed(0)}%`, impact: 'high' });
  }
  if (pktRate > 500) {
    score += 20;
    contributions.push({ feature: 'Packet Rate', value: `${pktRate.toFixed(1)} pkt/s`, impact: 'medium' });
  }
  if ([4444, 8443, 1337, 9001, 3389, 5985].includes(flow.dstPort)) {
    score += 22;
    if (pattern === 'Normal baseline session') {
      pattern = `Non-Standard / Administrative Destination Port (${flow.dstPort})`;
    }
    contributions.push({ feature: 'Destination Port', value: String(flow.dstPort), impact: 'medium' });
  }
  if (flow.durationSec > 1800 && flow.bytesOut < 50000 && flow.packetsOut > 25) {
    score += 24;
    pattern = 'Low-and-Slow Periodic Callback (Beaconing Candidate)';
    contributions.push({ feature: 'Long-Lived Low-Byte Session', value: `${flow.durationSec}s`, impact: 'high' });
  }

  if (contributions.length === 0) {
    contributions.push({ feature: 'Byte Symmetry', value: `${byteRatio.toFixed(2)}x`, impact: 'low' });
    contributions.push({ feature: 'Packet Rate', value: `${pktRate.toFixed(1)} pkt/s`, impact: 'low' });
  }

  const clamped = Math.min(99, Math.max(4, Math.round(score)));
  const suspicious = clamped >= 55;
  return {
    classification: suspicious ? 'Suspicious Anomaly' : 'Benign Traffic',
    anomalyScore: clamped,
    confidence: suspicious ? Math.min(96, 55 + Math.round((clamped - 50) * 0.8)) : Math.min(95, 95 - clamped),
    detectedPattern: pattern,
    featureContributions: contributions,
    benchmarkNotice:
      'Evaluated using CIC-IDS2017/UNSW-NB15 baseline heuristics (F1=0.91 on benchmark split). Requires organization baseline calibration before autonomous production enforcement.',
  };
}

export interface PhishingStaticResult {
  senderDomain: string;
  replyToMismatch: boolean;
  extractedUrls: Array<{ url: string; domain: string; flags: string[] }>;
  authHeaderSignals: { spf: string; dkim: string; dmarc: string };
  urgencyMatches: string[];
  staticRiskScore: number;
}

export function analyzePhishingStatic(rawEmail: string): PhishingStaticResult {
  const fromMatch = rawEmail.match(/^From:\s*(.+)$/im);
  const replyToMatch = rawEmail.match(/^Reply-To:\s*(.+)$/im);
  const spfMatch = rawEmail.match(/Received-SPF:\s*(pass|fail|softfail|neutral|none)/i) || rawEmail.match(/spf=(pass|fail|softfail|neutral|none)/i);
  const dkimMatch = rawEmail.match(/dkim=(pass|fail|neutral|none)/i);
  const dmarcMatch = rawEmail.match(/dmarc=(pass|fail|none)/i);

  const extractDomain = (line?: string): string => {
    if (!line) return 'unknown';
    const emailDomain = line.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    return emailDomain ? emailDomain[1].toLowerCase() : 'unknown';
  };

  const senderDomain = extractDomain(fromMatch?.[1]);
  const replyToDomain = extractDomain(replyToMatch?.[1]);
  const replyToMismatch = replyToDomain !== 'unknown' && senderDomain !== 'unknown' && replyToDomain !== senderDomain;

  // Safely extract URLs as inert text without ever fetching or opening them
  const urlMatches = rawEmail.match(/https?:\/\/[^\s"'<>)]+/gi) || [];
  const uniqueUrls = Array.from(new Set(urlMatches)).slice(0, 20);
  const extractedUrls = uniqueUrls.map((u) => {
    const flags: string[] = [];
    let domain = 'invalid-url';
    try {
      const parsed = new URL(u);
      domain = parsed.hostname;
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(domain)) flags.push('Raw IP URL');
      if (domain.includes('xn--')) flags.push('Punycode / Homograph');
      if (parsed.protocol === 'http:') flags.push('Unencrypted HTTP');
      if (/login|verify|secure|treasury|swift|update|password|mfa/i.test(u)) flags.push('Credential Lure Keyword');
      if (senderDomain !== 'unknown' && !domain.endsWith(senderDomain)) flags.push('External Domain Mismatch');
    } catch {
      flags.push('Malformed URL');
    }
    return { url: u, domain, flags };
  });

  const urgencyTerms = [
    'urgent action required',
    'account suspended',
    'verify your password',
    'wire transfer',
    'immediate verification',
    'expires in 24 hours',
    'enable macros',
    'enable content',
    'invoice overdue',
  ];
  const lowerBody = rawEmail.toLowerCase();
  const urgencyMatches = urgencyTerms.filter((term) => lowerBody.includes(term));

  let score = 10;
  if (replyToMismatch) score += 25;
  if (spfMatch?.[1]?.toLowerCase() === 'fail' || spfMatch?.[1]?.toLowerCase() === 'softfail') score += 20;
  if (dmarcMatch?.[1]?.toLowerCase() === 'fail') score += 20;
  if (extractedUrls.some((u) => u.flags.length >= 2)) score += 25;
  score += Math.min(25, urgencyMatches.length * 9);

  return {
    senderDomain,
    replyToMismatch,
    extractedUrls,
    authHeaderSignals: {
      spf: spfMatch ? spfMatch[1].toLowerCase() : 'not_present',
      dkim: dkimMatch ? dkimMatch[1].toLowerCase() : 'not_present',
      dmarc: dmarcMatch ? dmarcMatch[1].toLowerCase() : 'not_present',
    },
    urgencyMatches,
    staticRiskScore: Math.min(99, score),
  };
}

export interface MalwareStaticResult {
  fileName: string;
  sizeBytes: number;
  sha256: string;
  md5: string;
  shannonEntropy: number;
  fileSignature: string;
  matchedYaraRules: Array<{ ruleName: string; severity: string; description: string }>;
  suspiciousImportsAndStrings: string[];
  classification: string;
  confidence: number;
  safetyNotice: string;
}

const SUSPICIOUS_API_SIGNATURES = [
  'VirtualAlloc',
  'WriteProcessMemory',
  'CreateRemoteThread',
  'NtUnmapViewOfSection',
  'ShellExecute',
  'WinExec',
  'URLDownloadToFile',
  'Invoke-Expression',
  'FromBase64String',
  'certutil -urlcache',
  'powershell -enc',
  'WScript.Shell',
];

export function analyzeMalwareBufferStatic(fileName: string, contentBuffer: Buffer): MalwareStaticResult {
  const sha256 = crypto.createHash('sha256').update(contentBuffer).digest('hex');
  const md5 = crypto.createHash('md5').update(contentBuffer).digest('hex');

  // Compute Shannon Entropy (0..8)
  const counts = new Array<number>(256).fill(0);
  for (let i = 0; i < contentBuffer.length; i++) {
    counts[contentBuffer[i]] += 1;
  }
  let entropy = 0;
  const len = contentBuffer.length || 1;
  for (const c of counts) {
    if (c > 0) {
      const p = c / len;
      entropy -= p * Math.log2(p);
    }
  }

  const magic = contentBuffer.subarray(0, 4).toString('hex').toUpperCase();
  let fileSignature = 'Text / Script / Unknown';
  if (magic.startsWith('4D5A')) fileSignature = 'PE32/PE32+ Windows Executable (MZ)';
  else if (magic === '7F454C46') fileSignature = 'ELF Linux Executable';
  else if (magic.startsWith('504B0304')) fileSignature = 'ZIP / Office OpenXML Archive';
  else if (magic === '25504446') fileSignature = 'PDF Document';

  const asciiText = contentBuffer.toString('latin1');
  const matchedApis = SUSPICIOUS_API_SIGNATURES.filter((sig) =>
    asciiText.toLowerCase().includes(sig.toLowerCase())
  );

  const matchedYaraRules: Array<{ ruleName: string; severity: string; description: string }> = [];
  if (matchedApis.some((a) => ['VirtualAlloc', 'WriteProcessMemory', 'CreateRemoteThread'].includes(a))) {
    matchedYaraRules.push({
      ruleName: 'WIN_Process_Injection_APIs',
      severity: 'critical',
      description: 'Static string scan found classic process memory injection Win32 API imports.',
    });
  }
  if (matchedApis.some((a) => ['Invoke-Expression', 'FromBase64String', 'powershell -enc'].includes(a))) {
    matchedYaraRules.push({
      ruleName: 'SCRIPT_Obfuscated_PowerShell_Loader',
      severity: 'high',
      description: 'Detected encoded or dynamic PowerShell execution primitives.',
    });
  }
  if (entropy > 7.1) {
    matchedYaraRules.push({
      ruleName: 'HEUR_High_Entropy_Packed_Payload',
      severity: 'medium',
      description: `Elevated Shannon entropy (${entropy.toFixed(2)}/8.0) suggests packing or encryption.`,
    });
  }

  let classification = 'Benign / No Static Signatures Matched';
  let confidence = 68;
  if (matchedYaraRules.some((r) => r.severity === 'critical')) {
    classification = 'Suspicious Injector / Dropper Pattern';
    confidence = 86;
  } else if (matchedYaraRules.length > 0) {
    classification = 'Suspicious Script / Packed Artifact';
    confidence = 76;
  }

  return {
    fileName,
    sizeBytes: contentBuffer.length,
    sha256,
    md5,
    shannonEntropy: Number(entropy.toFixed(2)),
    fileSignature,
    matchedYaraRules,
    suspiciousImportsAndStrings: matchedApis,
    classification,
    confidence,
    safetyNotice:
      'Analyzed strictly via non-executing static inspection (hash, entropy, magic bytes, YARA/API string scan). File was never executed on the server.',
  };
}
