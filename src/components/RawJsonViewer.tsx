import React, { useState } from 'react';
import { Copy, Check, Download, FileJson } from 'lucide-react';
import { AuditResponse } from '../types';

interface RawJsonViewerProps {
  auditResult: AuditResponse;
}

export const RawJsonViewer: React.FC<RawJsonViewerProps> = ({ auditResult }) => {
  const [copied, setCopied] = useState(false);

  const cleanJson = {
    project_status: auditResult.project_status,
    security_health_score: auditResult.security_health_score,
    findings_summary: auditResult.findings_summary,
    diagnostics: auditResult.diagnostics,
  };

  const jsonString = JSON.stringify(cleanJson, null, 2);

  const handleCopy = () => {
    navigator.clipboard.writeText(jsonString);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadJson = () => {
    const blob = new Blob([jsonString], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `audit-results-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
      {/* Header bar */}
      <div className="px-4 py-3 bg-slate-950 border-b border-slate-800 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <FileJson className="w-4 h-4 text-blue-400" />
          <span className="text-xs font-semibold text-slate-200">
            Raw JSON Output
          </span>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={handleCopy}
            className="flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>

          <button
            onClick={handleDownloadJson}
            className="flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-blue-400" />
            <span>Download .json</span>
          </button>
        </div>
      </div>

      {/* JSON Viewer */}
      <div className="p-4 bg-slate-950 font-mono text-xs leading-relaxed text-slate-300 overflow-x-auto max-h-[500px]">
        <pre className="whitespace-pre">{jsonString}</pre>
      </div>
    </div>
  );
};
