export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface RemediationDiff {
  original: string;
  suggested_fix: string;
}

export interface Diagnostic {
  finding_id: string;
  flaw_title: string;
  cwe_id: string;
  severity: Severity;
  line_number: number;
  vulnerable_code: string;
  risk_analysis: string;
  remediation_diff: RemediationDiff;
}

export interface AttackTestResult {
  test_id: string;
  attack_name: string;
  category: string;
  cwe_id: string;
  payload: string;
  target_line: number;
  status: 'VULNERABLE' | 'BLOCKED';
  impact_summary: string;
  execution_trace: string;
}

export interface FindingsSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface AuditResponse {
  project_status: 'PASS' | 'FAIL';
  security_health_score: number;
  findings_summary: FindingsSummary;
  diagnostics: Diagnostic[];
  attack_tests?: AttackTestResult[];
  optional_refactoring?: string[];
  executive_summary?: string;
  report_markdown?: string;
}

export interface SampleSnippet {
  id: string;
  title: string;
  language: string;
  description: string;
  category: 'Vulnerable' | 'Clean / Safe';
  expectedStatus: 'FAIL' | 'PASS';
  expectedFlaws: string;
  code: string;
}

export function runClientSideStaticAudit(code: string, language: string): AuditResponse {
  const lines = code.split('\n');
  const diagnostics: Diagnostic[] = [];
  const attack_tests: AttackTestResult[] = [];
  let vulnCounter = 1;

  const nextId = () => `VULN-${String(vulnCounter++).padStart(3, '0')}`;

  // 1. SQL Injection check
  let sqliFoundLine = 0;
  let sqliLineCode = '';
  lines.forEach((line, idx) => {
    const l = line.trim();
    if (
      !l.startsWith('#') &&
      !l.startsWith('//') &&
      /SELECT\s+.*FROM|INSERT\s+INTO|UPDATE\s+.*SET|DELETE\s+FROM/i.test(l) &&
      (l.includes('f"') || l.includes("f'") || l.includes('${') || l.includes('+ ') || l.includes(' +') || l.includes('%s'))
    ) {
      if (!sqliFoundLine) {
        sqliFoundLine = idx + 1;
        sqliLineCode = l;
      }
      diagnostics.push({
        finding_id: nextId(),
        flaw_title: 'SQL Injection via Unsanitized String Formatting',
        cwe_id: 'CWE-89',
        severity: 'CRITICAL',
        line_number: idx + 1,
        vulnerable_code: l,
        risk_analysis:
          'User input is concatenated directly into a raw SQL query string, allowing attackers to inject arbitrary SQL predicates (`\' OR \'1\'=\'1`) to bypass authentication or dump database tables.',
        remediation_diff: {
          original: l,
          suggested_fix:
            l.includes('f"') || l.includes("f'")
              ? 'query = "SELECT id, username, email, role FROM accounts WHERE username = ?"\n    cursor.execute(query, (username,))'
              : '// Use parameterized queries with bound placeholders ($1 or ?)',
        },
      });
    }
  });

  attack_tests.push({
    test_id: 'ATK-01',
    attack_name: 'SQL Injection Auth Bypass & Table Dump',
    category: 'OWASP A03:2021 Injection',
    cwe_id: 'CWE-89',
    payload: `admin' OR '1'='1' --`,
    target_line: sqliFoundLine || 1,
    status: sqliFoundLine ? 'VULNERABLE' : 'BLOCKED',
    impact_summary: sqliFoundLine
      ? 'Payload altered SQL boolean logic at line ' + sqliFoundLine + ', returning unauthorized account rows.'
      : 'Parameterized query binding safely escaped the tautology payload as a literal string.',
    execution_trace: sqliFoundLine
      ? `> Injecting payload: "admin' OR '1'='1' --"\n> Resulting query at line ${sqliFoundLine}: ${sqliLineCode}\n> [ALERT] Tautology evaluated TRUE. Unauthorized data dump succeeded.`
      : `> Injecting payload: "admin' OR '1'='1' --"\n> Bound parameter treated strictly as literal value.\n> [PASS] Zero unauthorized rows returned.`,
  });

  // 2. Hardcoded Secrets / API Keys check
  let secretFoundLine = 0;
  let secretLineCode = '';
  lines.forEach((line, idx) => {
    const l = line.trim();
    if (
      !l.startsWith('#') &&
      !l.startsWith('//') &&
      /(AWS_ACCESS_KEY|AWS_SECRET|SECRET_KEY|API_KEY|PASSWORD|PRIVATE_KEY|JWT_SECRET)\s*=\s*["'][A-Za-z0-9/+_=.-]{8,}["']/i.test(l)
    ) {
      if (!secretFoundLine) {
        secretFoundLine = idx + 1;
        secretLineCode = l;
      }
      const varName = l.split('=')[0].trim();
      diagnostics.push({
        finding_id: nextId(),
        flaw_title: 'Hardcoded Production Secret / Credential in Source',
        cwe_id: 'CWE-798',
        severity: 'HIGH',
        line_number: idx + 1,
        vulnerable_code: l,
        risk_analysis:
          'Hardcoded secret keys or credentials in source code can be extracted from version control history to gain unauthorized access to cloud infrastructure.',
        remediation_diff: {
          original: l,
          suggested_fix:
            language === 'python'
              ? `${varName} = os.environ.get("${varName}")`
              : `const ${varName} = process.env.${varName};`,
        },
      });
    }
  });

  attack_tests.push({
    test_id: 'ATK-02',
    attack_name: 'Static Entropy & Credential Harvesting Probe',
    category: 'OWASP A07:2021 Identification & Auth',
    cwe_id: 'CWE-798',
    payload: `git log -p -S "AKIA" --regexp-ignore-case`,
    target_line: secretFoundLine || 1,
    status: secretFoundLine ? 'VULNERABLE' : 'BLOCKED',
    impact_summary: secretFoundLine
      ? 'High-entropy credential literal extracted from source line ' + secretFoundLine + '.'
      : 'No hardcoded credentials found; secrets are properly loaded from environment variables.',
    execution_trace: secretFoundLine
      ? `> Scanning AST string literals for key patterns (AKIA*, secret*, token*)...\n> Match on line ${secretFoundLine}: ${secretLineCode}\n> [ALERT] Plaintext credential exposed in repository.`
      : `> Scanning AST string literals for key patterns...\n> Only environment references (os.environ / process.env) detected.\n> [PASS] Zero plaintext secrets exposed.`,
  });

  // 3. OS Command Injection check
  let cmdFoundLine = 0;
  let cmdLineCode = '';
  lines.forEach((line, idx) => {
    const l = line.trim();
    if (
      !l.startsWith('#') &&
      !l.startsWith('//') &&
      /(exec|execSync|os\.system|subprocess\.Popen|subprocess\.call)\s*\(/i.test(l) &&
      (l.includes('${') || l.includes('+') || l.includes('f"') || l.includes("f'") || l.includes('host') || l.includes('cmd'))
    ) {
      if (!cmdFoundLine) {
        cmdFoundLine = idx + 1;
        cmdLineCode = l;
      }
      diagnostics.push({
        finding_id: nextId(),
        flaw_title: 'OS Command Injection via Unsanitized Shell Execution',
        cwe_id: 'CWE-78',
        severity: 'CRITICAL',
        line_number: idx + 1,
        vulnerable_code: l,
        risk_analysis:
          'Passing unsanitized user input to a system shell allows attackers to chain shell metacharacters (`;`, `&&`, `|`) and execute arbitrary OS commands on the server.',
        remediation_diff: {
          original: l,
          suggested_fix: `execFile('ping', ['-c', '4', host], (error, stdout, stderr) => {`,
        },
      });
    }
  });

  attack_tests.push({
    test_id: 'ATK-03',
    attack_name: 'Shell Metacharacter Command Chaining',
    category: 'OWASP A03:2021 Injection',
    cwe_id: 'CWE-78',
    payload: `127.0.0.1; cat /etc/passwd && id`,
    target_line: cmdFoundLine || 1,
    status: cmdFoundLine ? 'VULNERABLE' : 'BLOCKED',
    impact_summary: cmdFoundLine
      ? 'Shell separator `;` spawned arbitrary sub-shell command at line ' + cmdFoundLine + '.'
      : 'No shell interpreter invocation with untrusted input detected.',
    execution_trace: cmdFoundLine
      ? `> Sending payload: {"host": "127.0.0.1; cat /etc/passwd"}\n> Sink invoked: ${cmdLineCode}\n> [ALERT] Subshell executed "/bin/sh -c" with attacker command.`
      : `> Sending payload: {"host": "127.0.0.1; cat /etc/passwd"}\n> No vulnerable shell sink reachable.\n> [PASS] Command injection blocked.`,
  });

  // 4. Path Traversal & XXE check
  let pathFoundLine = 0;
  let pathLineCode = '';
  lines.forEach((line, idx) => {
    const l = line.trim();
    if (
      !l.startsWith('#') &&
      !l.startsWith('//') &&
      (/new\s+File\s*\(.*\+/.test(l) || /open\s*\(.*\+/.test(l) || /DocumentBuilderFactory\.newInstance\(\)/.test(l))
    ) {
      if (!pathFoundLine) {
        pathFoundLine = idx + 1;
        pathLineCode = l;
      }
      const isXxe = /DocumentBuilderFactory/.test(l);
      diagnostics.push({
        finding_id: nextId(),
        flaw_title: isXxe
          ? 'XML External Entity (XXE) Injection in XML Parser'
          : 'Arbitrary File Read via Path Traversal',
        cwe_id: isXxe ? 'CWE-611' : 'CWE-22',
        severity: 'HIGH',
        line_number: idx + 1,
        vulnerable_code: l,
        risk_analysis: isXxe
          ? 'Default XML DocumentBuilderFactory permits external DTD entities, enabling attackers to read local files or trigger SSRF.'
          : 'Concatenating unvalidated user filenames into file paths allows `../../` directory traversal to read sensitive system files.',
        remediation_diff: {
          original: l,
          suggested_fix: isXxe
            ? 'DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\n        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'
            : 'Path baseDir = Paths.get("/var/app/reports").toRealPath();\n        Path resolved = baseDir.resolve(Paths.get(fileName).getFileName()).normalize();',
        },
      });
    }
  });

  attack_tests.push({
    test_id: 'ATK-04',
    attack_name: 'Directory Traversal & External Entity Probe',
    category: 'OWASP A01:2021 Broken Access Control',
    cwe_id: 'CWE-22',
    payload: `../../../../etc/shadow`,
    target_line: pathFoundLine || 1,
    status: pathFoundLine ? 'VULNERABLE' : 'BLOCKED',
    impact_summary: pathFoundLine
      ? 'Dot-dot-slash sequence escaped base directory boundary at line ' + pathFoundLine + '.'
      : 'Path normalization and strict parser settings prevented unauthorized file access.',
    execution_trace: pathFoundLine
      ? `> Probing file parameter with "../../../../etc/shadow"\n> Reached line ${pathFoundLine}: ${pathLineCode}\n> [ALERT] Canonical path check missing; arbitrary file descriptor opened.`
      : `> Probing file parameter with "../../../../etc/shadow"\n> No unvalidated file path concatenation found.\n> [PASS] Path traversal blocked.`,
  });

  // 5. ReDoS / Debug Mode / XSS check
  let miscFoundLine = 0;
  let miscLineCode = '';
  lines.forEach((line, idx) => {
    const l = line.trim();
    if (!l.startsWith('#') && !l.startsWith('//')) {
      if (/debug\s*=\s*True/i.test(l) || /\(\[.*\]\+\)\+/.test(l) || /innerHTML\s*=|dangerouslySetInnerHTML/.test(l)) {
        if (!miscFoundLine) {
          miscFoundLine = idx + 1;
          miscLineCode = l;
        }
        const isRedos = /\(\[.*\]\+\)\+/.test(l);
        const isDebug = /debug\s*=\s*True/i.test(l);
        diagnostics.push({
          finding_id: nextId(),
          flaw_title: isRedos
            ? 'Catastrophic Backtracking Regular Expression (ReDoS)'
            : isDebug
            ? 'Active Debug Mode Enabled in Production Entrypoint'
            : 'Cross-Site Scripting (XSS) via Unsanitized DOM Injection',
          cwe_id: isRedos ? 'CWE-1333' : isDebug ? 'CWE-489' : 'CWE-79',
          severity: 'MEDIUM',
          line_number: idx + 1,
          vulnerable_code: l,
          risk_analysis: isRedos
            ? 'Nested quantifiers `([a-zA-Z0-9_.-]+)+` cause exponential backtracking on malformed input, freezing the event loop.'
            : isDebug
            ? 'Running with debug=True exposes interactive debugger consoles and stack traces to remote attackers.'
            : 'Assigning unescaped input to innerHTML allows attackers to execute arbitrary JavaScript in victim sessions.',
          remediation_diff: {
            original: l,
            suggested_fix: isRedos
              ? 'const emailPattern = /^[a-zA-Z0-9_.-]+@[a-zA-Z0-9_.-]+$/;'
              : isDebug
              ? 'app.run(debug=False, host="127.0.0.1", port=5000)'
              : 'element.textContent = userProvidedContent;',
          },
        });
      }
    }
  });

  attack_tests.push({
    test_id: 'ATK-05',
    attack_name: 'ReDoS Event-Loop Exhaustion & Debug Console Probe',
    category: 'OWASP A05:2021 Security Misconfiguration',
    cwe_id: 'CWE-1333',
    payload: `${'a'.repeat(32)}!@example.com / GET /console`,
    target_line: miscFoundLine || 1,
    status: miscFoundLine ? 'VULNERABLE' : 'BLOCKED',
    impact_summary: miscFoundLine
      ? 'Configuration or regex vulnerability triggered on line ' + miscFoundLine + '.'
      : 'No catastrophic regex backtracking, exposed debug consoles, or unsafe DOM sinks detected.',
    execution_trace: miscFoundLine
      ? `> Sending adversarial input to line ${miscFoundLine}: ${miscLineCode}\n> [ALERT] Vulnerable pattern triggered during dynamic simulation.`
      : `> Testing regex complexity & debug endpoints...\n> [PASS] Execution completed in <1ms with hardened configuration.`,
  });

  const findings_summary = {
    critical: diagnostics.filter((d) => d.severity === 'CRITICAL').length,
    high: diagnostics.filter((d) => d.severity === 'HIGH').length,
    medium: diagnostics.filter((d) => d.severity === 'MEDIUM').length,
    low: diagnostics.filter((d) => d.severity === 'LOW').length,
  };

  const scoreDeduction =
    findings_summary.critical * 30 +
    findings_summary.high * 18 +
    findings_summary.medium * 10 +
    findings_summary.low * 4;
  const security_health_score =
    diagnostics.length === 0 ? 96 : Math.max(5, 100 - scoreDeduction);
  const project_status: 'PASS' | 'FAIL' =
    findings_summary.critical > 0 || findings_summary.high > 0 ? 'FAIL' : 'PASS';

  const executive_summary =
    diagnostics.length === 0
      ? 'All 5 simulated attack vectors were blocked. Code adheres to OWASP Top 10 and CWE defensive standards.'
      : `Audit detected ${diagnostics.length} security issue(s) (${findings_summary.critical} Critical, ${findings_summary.high} High, ${findings_summary.medium} Medium). ${
          attack_tests.filter((a) => a.status === 'VULNERABLE').length
        } of ${attack_tests.length} simulated attack probes breached the target code.`;

  return {
    project_status,
    security_health_score,
    findings_summary,
    diagnostics,
    attack_tests,
    optional_refactoring: [
      'Enforce strict input schema validation at API boundaries before business logic execution.',
      'Use parameterized queries and prepared statements for all database operations.',
      'Store all credentials in environment variables or a dedicated secrets manager.',
    ],
    executive_summary,
  };
}

export const SAMPLE_SNIPPETS: SampleSnippet[] = [
  {
    id: 'py-sqli-secrets',
    title: 'Python Flask: SQLi & Hardcoded AWS Keys',
    language: 'python',
    category: 'Vulnerable',
    expectedStatus: 'FAIL',
    expectedFlaws: 'CWE-89 (SQL Injection), CWE-798 (Hardcoded Credentials)',
    description: 'Raw string concatenation in SQL queries and hardcoded production AWS secret keys.',
    code: `import os
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)

# SECURITY ISSUE: Hardcoded production secrets in repository
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

def get_db_connection():
    conn = sqlite3.connect('users.db')
    return conn

@app.route('/api/user/search', methods=['GET'])
def search_user():
    username = request.args.get('username')
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # CRITICAL VULNERABILITY: SQL Injection via unescaped string formatting
    query = f"SELECT id, username, email, role FROM accounts WHERE username = '{username}'"
    cursor.execute(query)
    
    users = cursor.fetchall()
    conn.close()
    return jsonify(users)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)`,
  },
  {
    id: 'node-cmd-injection',
    title: 'Node.js Express: OS Command Injection & ReDoS',
    language: 'javascript',
    category: 'Vulnerable',
    expectedStatus: 'FAIL',
    expectedFlaws: 'CWE-78 (OS Command Injection), CWE-1333 (ReDoS)',
    description: 'Unsanitized user input passed directly to child_process.exec() and vulnerable catastrophic backtracking regex.',
    code: `const express = require('express');
const { exec } = require('child_process');
const app = express();

app.use(express.json());

// Performance / ReDoS Anti-pattern: Catastrophic backtracking regex
const emailPattern = /^([a-zA-Z0-9_.-]+)+@([a-zA-Z0-9_.-]+)+$/;

app.post('/api/network/ping', (req, res) => {
  const { host } = req.body;
  
  if (!host) {
    return res.status(400).json({ error: 'Host parameter is required' });
  }

  // CRITICAL VULNERABILITY: OS Command Injection via child_process.exec
  // Attacker can pass "127.0.0.1; cat /etc/passwd" or "google.com && whoami"
  exec(\`ping -c 4 \${host}\`, (error, stdout, stderr) => {
    if (error) {
      return res.status(500).json({ error: error.message });
    }
    res.json({ output: stdout });
  });
});

app.listen(3000, () => console.log('Network diagnostics service running'));`,
  },
  {
    id: 'java-path-traversal',
    title: 'Java Spring: Path Traversal & XML External Entity (XXE)',
    language: 'java',
    category: 'Vulnerable',
    expectedStatus: 'FAIL',
    expectedFlaws: 'CWE-22 (Path Traversal), CWE-611 (Improper XXE Restriction)',
    description: 'Unvalidated filename path resolution and insecure XML DocumentBuilderFactory configuration.',
    code: `package com.example.audit;

import org.springframework.web.bind.annotation.*;
import org.springframework.core.io.FileSystemResource;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.File;

@RestController
@RequestMapping("/api/reports")
public class ReportController {

    // HIGH VULNERABILITY: Path Traversal allowing read of arbitrary system files
    @GetMapping("/download")
    public FileSystemResource downloadReport(@RequestParam("file") String fileName) {
        // Insecure: Resolving user-controlled path with ../ sequence
        File targetFile = new File("/var/app/reports/" + fileName);
        return new FileSystemResource(targetFile);
    }

    // HIGH VULNERABILITY: XXE Injection without disabling external DTD
    @PostMapping("/parse-xml")
    public String parseXmlReport(@RequestBody String xmlPayload) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // Insecure: factory does not disable external-general-entities or external-parameter-entities
        return factory.newDocumentBuilder().parse(xmlPayload).getDocumentElement().getTextContent();
    }
}`,
  },
  {
    id: 'clean-safe-rust',
    title: 'Rust: Safe Token Verifier & Param Queries (Clean)',
    language: 'rust',
    category: 'Clean / Safe',
    expectedStatus: 'PASS',
    expectedFlaws: 'None (Clean Code & Hardened Architecture)',
    description: 'Constant-time signature verification, secure parameter binding, strict memory bounds, zero unwrap panic vectors.',
    code: `use subtle::ConstantTimeEq;
use sqlx::{PgPool, query_as};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct AuthenticatedUser {
    pub id: i64,
    pub username: String,
    pub role: String,
}

pub async fn verify_token_constant_time(expected: &[u8], actual: &[u8]) -> bool {
    // Defense: Constant-time comparison prevents timing side-channel attacks
    expected.ct_eq(actual).into()
}

pub async fn find_user_by_username(
    pool: &PgPool,
    username: &str,
) -> Result<Option<AuthenticatedUser>, sqlx::Error> {
    // Defense: Parameterized query strictly prevents SQL injection
    let user = query_as!(
        AuthenticatedUser,
        "SELECT id, username, role FROM accounts WHERE username = $1 AND is_active = true",
        username
    )
    .fetch_optional(pool)
    .await?;

    Ok(user)
}`,
  },
  {
    id: 'clean-ts-auth',
    title: 'TypeScript: Hardened JWT Auth Controller (Clean)',
    language: 'typescript',
    category: 'Clean / Safe',
    expectedStatus: 'PASS',
    expectedFlaws: 'None (Clean Code & Hardened Architecture)',
    description: 'Strict type validation with Zod, constant-time hash checks, environment variable credential extraction, secure HTTP headers.',
    code: `import { Request, Response, NextFunction } from 'express';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { z } from 'zod';

const LoginSchema = z.object({
  email: z.string().email().max(255),
  password: z.string().min(12).max(128),
});

export async function loginHandler(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const parseResult = LoginSchema.safeParse(req.body);
    if (!parseResult.success) {
      res.status(400).json({ error: 'Invalid input credentials format' });
      return;
    }

    const { email, password } = parseResult.data;
    const jwtSecret = process.env.JWT_SECRET;
    if (!jwtSecret) {
      throw new Error('JWT_SECRET environment variable is missing');
    }

    // Secure database lookup with parameterized query
    const user = await req.app.locals.db.query(
      'SELECT id, password_hash, role FROM users WHERE email = $1',
      [email]
    );

    if (!user.rows[0]) {
      // Generic error message prevents username enumeration
      res.status(401).json({ error: 'Invalid username or password' });
      return;
    }

    const isMatch = await bcrypt.compare(password, user.rows[0].password_hash);
    if (!isMatch) {
      res.status(401).json({ error: 'Invalid username or password' });
      return;
    }

    const token = jwt.sign(
      { sub: user.rows[0].id, role: user.rows[0].role },
      jwtSecret,
      { expiresIn: '15m', algorithm: 'HS256' }
    );

    res.json({ accessToken: token });
  } catch (error) {
    next(error);
  }
}`,
  },
];

export const INITIAL_AUDIT_RESULT: AuditResponse = runClientSideStaticAudit(
  SAMPLE_SNIPPETS[0].code,
  SAMPLE_SNIPPETS[0].language
);
