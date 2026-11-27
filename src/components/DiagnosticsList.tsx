import React, { useState } from 'react';
import {
  AlertTriangle,
  Flame,
  AlertCircle,
  Info,
  ExternalLink,
  Target,
  Wrench,
  Check,
  Copy,
  Search,
  Split,
} from 'lucide-react';
import { Diagnostic, Severity } from '../types';

interface DiagnosticsListProps {
  diagnostics: Diagnostic[];
  onSelectLine: (lineNumber: number) => void;
  onApplyFix: (original: string, replacement: string) => void;
  activeLineNumber?: number | null;
}

export const DiagnosticsList: React.FC<DiagnosticsListProps> = ({
  diagnostics,
  onSelectLine,
  onApplyFix,
  activeLineNumber,
}) => {
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [appliedFixId, setAppliedFixId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [diffViewMode, setDiffViewMode] = useState<'unified' | 'split'>('unified');

  const filtered = diagnostics.filter((diag) => {
    const matchesSeverity = severityFilter === 'ALL' || diag.severity === severityFilter;
    const matchesSearch =
      searchQuery === '' ||
      diag.flaw_title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      diag.cwe_id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      diag.finding_id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      diag.vulnerable_code.toLowerCase().includes(searchQuery.toLowerCase()) ||
      diag.risk_analysis.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesSeverity && matchesSearch;
  });

  const getSeverityMeta = (sev: Severity) => {
    switch (sev) {
      case 'CRITICAL':
        return {
          text: 'text-rose-400',
          icon: <Flame className="w-3.5 h-3.5 text-rose-400 shrink-0" />,
        };
      case 'HIGH':
        return {
          text: 'text-orange-400',
          icon: <AlertTriangle className="w-3.5 h-3.5 text-orange-400 shrink-0" />,
        };
      case 'MEDIUM':
        return {
          text: 'text-amber-400',
          icon: <AlertCircle className="w-3.5 h-3.5 text-amber-400 shrink-0" />,
        };
      case 'LOW':
      default:
        return {
          text: 'text-blue-400',
          icon: <Info className="w-3.5 h-3.5 text-blue-400 shrink-0" />,
        };
    }
  };

  const handleApply = (diag: Diagnostic) => {
    onApplyFix(diag.remediation_diff.original, diag.remediation_diff.suggested_fix);
    setAppliedFixId(diag.finding_id);
    setTimeout(() => setAppliedFixId(null), 3000);
  };

  const handleCopyFix = (diag: Diagnostic) => {
    navigator.clipboard.writeText(diag.remediation_diff.suggested_fix);
    setCopiedId(diag.finding_id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const getCweLink = (cwe: string) => {
    const num = cwe.replace(/[^0-9]/g, '');
    return num ? `https://cwe.mitre.org/data/definitions/${num}.html` : 'https://cwe.mitre.org/';
  };

  return (
    <div className="space-y-4">
      {/* Filter & Search Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center flex-wrap gap-1 p-1 bg-slate-950 rounded-lg border border-slate-800">
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => {
            const count =
              sev === 'ALL'
                ? diagnostics.length
                : diagnostics.filter((d) => d.severity === sev).length;
            const isSelected = severityFilter === sev;
            return (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums cursor-pointer ${
                  isSelected
                    ? 'bg-blue-600 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sev} ({count})
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2 flex-1 sm:flex-initial justify-end">
          <div className="relative w-full sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by flaw, CWE, or code..."
              className="w-full bg-slate-950 text-xs text-slate-200 py-2 pl-8 pr-3 rounded-lg border border-slate-800 focus:outline-none focus:border-blue-500 placeholder-slate-500"
            />
          </div>

          <button
            type="button"
            onClick={() => setDiffViewMode(diffViewMode === 'unified' ? 'split' : 'unified')}
            className="hidden md:flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Split className="w-3.5 h-3.5 text-blue-400" />
            <span className="capitalize">{diffViewMode} Diff</span>
          </button>
        </div>
      </div>

      {/* Findings List */}
      {filtered.length === 0 ? (
        <div className="bg-slate-900 border border-slate-800 rounded-lg p-8 text-center">
          <p className="text-slate-400 text-sm">No findings matched the selected filter.</p>
        </div>
      ) : (
        <div className="space-y-4">
          {filtered.map((diag) => {
            const sevMeta = getSeverityMeta(diag.severity);
            const isTargeted = activeLineNumber === diag.line_number;
            const isApplied = appliedFixId === diag.finding_id;
            const isCopied = copiedId === diag.finding_id;

            return (
              <div
                key={diag.finding_id}
                className={`bg-slate-900 border rounded-lg overflow-hidden transition-colors ${
                  isTargeted ? 'border-rose-500' : 'border-slate-800'
                }`}
              >
                {/* Card Header: Direct Title + Unboxed Metadata Kicker */}
                <div className="px-5 py-4 bg-slate-950/60 border-b border-slate-800 flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1">
                    {/* Quiet 1-line unboxed metadata kicker */}
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono tabular-nums text-slate-400">
                      <span className="text-slate-300 font-semibold">{diag.finding_id}</span>
                      <span aria-hidden="true">·</span>
                      <span className={`inline-flex items-center gap-1 font-semibold ${sevMeta.text}`}>
                        {sevMeta.icon}
                        {diag.severity}
                      </span>
                      <span aria-hidden="true">·</span>
                      <a
                        href={getCweLink(diag.cwe_id)}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-blue-400 hover:underline inline-flex items-center gap-1"
                      >
                        <span>{diag.cwe_id}</span>
                        <ExternalLink className="w-3 h-3" />
                      </a>
                      <span aria-hidden="true">·</span>
                      <button
                        type="button"
                        onClick={() => onSelectLine(diag.line_number)}
                        className="text-slate-300 hover:text-white hover:underline inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Target className="w-3 h-3 text-rose-400" />
                        <span>Line {diag.line_number}</span>
                      </button>
                    </div>

                    <h3 className="text-base font-semibold text-white">
                      {diag.flaw_title}
                    </h3>
                  </div>

                  {/* Interactive Action Buttons */}
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleCopyFix(diag)}
                      className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {isCopied ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5 text-slate-400" />
                          <span>Copy Fix</span>
                        </>
                      )}
                    </button>

                    <button
                      type="button"
                      onClick={() => handleApply(diag)}
                      disabled={isApplied}
                      className="flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {isApplied ? (
                        <>
                          <Check className="w-3.5 h-3.5" />
                          <span>Fix Applied</span>
                        </>
                      ) : (
                        <>
                          <Wrench className="w-3.5 h-3.5" />
                          <span>Apply Fix to Code</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>

                {/* Card Body */}
                <div className="p-5 space-y-4">
                  {/* Why this is a security risk */}
                  <div className="text-xs text-slate-300 leading-relaxed">
                    <span className="font-semibold text-slate-100">Security Risk: </span>
                    {diag.risk_analysis}
                  </div>

                  {/* Vulnerable Code */}
                  <div>
                    <div className="text-xs font-medium text-slate-400 mb-1.5 tabular-nums">
                      Vulnerable Code (Line {diag.line_number})
                    </div>
                    <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 font-mono text-xs text-rose-300 overflow-x-auto whitespace-pre">
                      {diag.vulnerable_code}
                    </div>
                  </div>

                  {/* Remediation Diff */}
                  <div>
                    <div className="text-xs font-medium text-slate-400 mb-1.5 flex items-center justify-between">
                      <span>Suggested Code Remediation Diff</span>
                      <span className="text-slate-500">Click "Apply Fix to Code" to patch</span>
                    </div>

                    {diffViewMode === 'unified' ? (
                      <div className="rounded-lg overflow-hidden border border-slate-800 bg-slate-950 font-mono text-xs">
                        <div className="p-3 bg-rose-950/25 border-b border-slate-800 text-rose-300 overflow-x-auto whitespace-pre flex items-start gap-2">
                          <span className="select-none font-bold text-rose-400">-</span>
                          <span className="flex-1">{diag.remediation_diff.original}</span>
                        </div>
                        <div className="p-3 bg-emerald-950/25 text-emerald-300 overflow-x-auto whitespace-pre flex items-start gap-2">
                          <span className="select-none font-bold text-emerald-400">+</span>
                          <span className="flex-1">{diag.remediation_diff.suggested_fix}</span>
                        </div>
                      </div>
                    ) : (
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div className="rounded-lg overflow-hidden border border-slate-800 bg-slate-950 font-mono text-xs">
                          <div className="px-3 py-1.5 bg-rose-950/30 border-b border-slate-800 text-xs font-medium text-rose-300">
                            Original Vulnerable Code (-)
                          </div>
                          <div className="p-3 text-rose-300 overflow-x-auto whitespace-pre">
                            {diag.remediation_diff.original}
                          </div>
                        </div>

                        <div className="rounded-lg overflow-hidden border border-slate-800 bg-slate-950 font-mono text-xs">
                          <div className="px-3 py-1.5 bg-emerald-950/30 border-b border-slate-800 text-xs font-medium text-emerald-300">
                            Suggested Secure Fix (+)
                          </div>
                          <div className="p-3 text-emerald-300 overflow-x-auto whitespace-pre">
                            {diag.remediation_diff.suggested_fix}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
