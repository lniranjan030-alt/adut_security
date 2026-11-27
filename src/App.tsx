import React, { useState } from 'react';
import { Header } from './components/Header';
import { SecurityScoreGauge } from './components/SecurityScoreGauge';
import { CodeEditor } from './components/CodeEditor';
import { DiagnosticsList } from './components/DiagnosticsList';
import { AttackSessionView } from './components/AttackSessionView';
import { MarkdownReportView } from './components/MarkdownReportView';
import { SafeCodeVerification } from './components/SafeCodeVerification';
import { RawJsonViewer } from './components/RawJsonViewer';
import { AuditStandardsModal } from './components/AuditStandardsModal';
import {
  AuditResponse,
  SAMPLE_SNIPPETS,
  SampleSnippet,
  INITIAL_AUDIT_RESULT,
  runClientSideStaticAudit,
} from './types';
import {
  FileJson,
  Layers,
  Code2,
  FileText,
  Terminal,
  Check,
} from 'lucide-react';

export default function App() {
  const [code, setCode] = useState<string>(SAMPLE_SNIPPETS[0].code);
  const [language, setLanguage] = useState<string>(SAMPLE_SNIPPETS[0].language);
  const [inputMode, setInputMode] = useState<'snippet' | 'diff'>('snippet');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [auditResult, setAuditResult] = useState<AuditResponse>(INITIAL_AUDIT_RESULT);
  const [activeLineNumber, setActiveLineNumber] = useState<number | null>(null);
  const [activeTab, setActiveTab] = useState<'attacks' | 'diagnostics' | 'report' | 'json'>('attacks');
  const [isStandardsOpen, setIsStandardsOpen] = useState<boolean>(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);

  const [selectedStandards, setSelectedStandards] = useState<string[]>([
    'OWASP Top 10 (2021)',
    'CWE Top 25 Benchmarks',
    'Performance & Resource Bugs',
    'Hardcoded Secret & Key Detection',
    'Code Maintainability & Style',
  ]);
  const [strictness, setStrictness] = useState<string>('strict');

  const showToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 3500);
  };

  const runAudit = async (codeToAudit = code, langToAudit = language) => {
    if (!codeToAudit.trim()) return;

    setIsLoading(true);
    setActiveLineNumber(null);

    // 1. Compute instant client-side static analysis + attack simulation immediately so scan is fast
    const instantResult = runClientSideStaticAudit(codeToAudit, langToAudit);

    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 5000);

      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code: codeToAudit,
          language: langToAudit,
          standards: selectedStandards,
          strictness,
        }),
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      const contentType = res.headers.get('content-type') || '';
      const text = await res.text();

      if (
        res.ok &&
        contentType.includes('application/json') &&
        !text.trim().startsWith('<') &&
        !text.includes('<!doctype')
      ) {
        const data: AuditResponse = JSON.parse(text);
        if (!data.attack_tests || data.attack_tests.length === 0) {
          data.attack_tests = instantResult.attack_tests;
        }
        setAuditResult(data);
      } else {
        // Silently deliver fast deterministic analysis if proxy returns HTML warmup page
        setAuditResult(instantResult);
      }
    } catch {
      // Deliver deterministic static analysis & attack tests immediately on timeout or offline
      setAuditResult(instantResult);
    } finally {
      setIsLoading(false);
    }
  };

  const handleSelectSample = (sample: SampleSnippet) => {
    setCode(sample.code);
    setLanguage(sample.language);
    // Update immediately for zero-latency responsiveness, then refine via backend
    const immediate = runClientSideStaticAudit(sample.code, sample.language);
    setAuditResult(immediate);
    showToast(`Loaded benchmark sample: ${sample.title}`);
    runAudit(sample.code, sample.language);
  };

  const handleApplyFix = (original: string, replacement: string) => {
    let updatedCode = code;
    if (code.includes(original)) {
      updatedCode = code.replace(original, replacement);
    } else {
      const trimmedOrig = original.trim();
      const lines = code.split('\n');
      const idx = lines.findIndex((l) => l.trim() === trimmedOrig || l.includes(trimmedOrig));
      if (idx !== -1) {
        lines[idx] = replacement;
        updatedCode = lines.join('\n');
      } else {
        showToast('Could not locate exact line match; verify code in editor.');
        return;
      }
    }

    setCode(updatedCode);
    const reAudited = runClientSideStaticAudit(updatedCode, language);
    setAuditResult(reAudited);
    showToast('Remediation patch applied and security score updated.');
  };

  const handleSelectLine = (lineNum: number) => {
    setActiveLineNumber(lineNum);
    document.getElementById('editor-section')?.scrollIntoView({ behavior: 'smooth' });
  };

  const attackTests = auditResult.attack_tests || [];
  const breachedCount = attackTests.filter((t) => t.status === 'VULNERABLE').length;

  return (
    <div id="top" className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Bar Contract Header */}
      <Header
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        onOpenStandards={() => setIsStandardsOpen(true)}
        onRunAudit={() => runAudit()}
        isLoading={isLoading}
      />

      {/* Toast Notification (No decorative pulsing dot) */}
      {toastMessage && (
        <div className="fixed bottom-6 right-6 z-50 bg-slate-900 border border-slate-700 text-slate-100 px-4 py-3 rounded-lg shadow-xl flex items-center gap-2 text-xs">
          <Check className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{toastMessage}</span>
        </div>
      )}

      {/* Main Content Container */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-6 space-y-6">
        {/* Top Score & Attack Telemetry Summary */}
        <SecurityScoreGauge auditResult={auditResult} />

        {/* Code Input & Editor Section */}
        <section id="editor-section" className="space-y-2">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Code2 className="w-4 h-4 text-blue-400" />
              <span>01. Source Code & Repository Input</span>
            </h2>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <span>{selectedStandards.length} Security Benchmarks Active</span>
              <span aria-hidden="true">·</span>
              <button
                type="button"
                onClick={() => setIsStandardsOpen(true)}
                className="text-blue-400 hover:underline cursor-pointer"
              >
                Configure Rules
              </button>
            </div>
          </div>

          <CodeEditor
            code={code}
            setCode={setCode}
            language={language}
            setLanguage={setLanguage}
            inputMode={inputMode}
            setInputMode={setInputMode}
            onAudit={() => runAudit()}
            isLoading={isLoading}
            activeLineNumber={activeLineNumber}
            onSelectSample={handleSelectSample}
          />
        </section>

        {/* Audit & Attack Simulation Section */}
        <section id="results-section" className="space-y-4 pt-2">
          <div className="flex flex-wrap items-center justify-between border-b border-slate-800 pb-3 gap-4">
            <div>
              <h2 className="text-sm font-semibold text-white">
                02. Attack Simulation & Vulnerability Analysis
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Inspect live attack payloads tested against your code and apply one-click patches
              </p>
            </div>

            {/* Segmented View Switcher */}
            <div className="flex items-center flex-wrap gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg">
              <button
                type="button"
                onClick={() => setActiveTab('attacks')}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer ${
                  activeTab === 'attacks'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Terminal className="w-3.5 h-3.5" />
                <span>
                  Attack Session ({breachedCount} Breached / {attackTests.length} Probes)
                </span>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab('diagnostics')}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer ${
                  activeTab === 'diagnostics'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Layers className="w-3.5 h-3.5" />
                <span>Vulnerabilities & Fixes ({auditResult.diagnostics.length})</span>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab('report')}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === 'report'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <FileText className="w-3.5 h-3.5" />
                <span>Audit Report</span>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab('json')}
                className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  activeTab === 'json'
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <FileJson className="w-3.5 h-3.5" />
                <span>Raw JSON</span>
              </button>
            </div>
          </div>

          {/* Active Tab Content */}
          {activeTab === 'attacks' ? (
            <AttackSessionView
              attackTests={attackTests}
              onSelectLine={handleSelectLine}
              onRerunAudit={() => runAudit()}
            />
          ) : activeTab === 'diagnostics' ? (
            auditResult.project_status === 'PASS' && auditResult.diagnostics.length === 0 ? (
              <SafeCodeVerification auditResult={auditResult} />
            ) : (
              <DiagnosticsList
                diagnostics={auditResult.diagnostics}
                onSelectLine={handleSelectLine}
                onApplyFix={handleApplyFix}
                activeLineNumber={activeLineNumber}
              />
            )
          ) : activeTab === 'report' ? (
            <MarkdownReportView
              auditResult={auditResult}
              onSwitchToDiagnostics={() => setActiveTab('diagnostics')}
            />
          ) : (
            <RawJsonViewer auditResult={auditResult} />
          )}
        </section>
      </main>

      {/* Standards Configuration Modal */}
      <AuditStandardsModal
        isOpen={isStandardsOpen}
        onClose={() => setIsStandardsOpen(false)}
        selectedStandards={selectedStandards}
        setSelectedStandards={setSelectedStandards}
        strictness={strictness}
        setStrictness={setStrictness}
      />
    </div>
  );
}
