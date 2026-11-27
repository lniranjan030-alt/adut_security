import React from 'react';
import { ShieldCheck, CheckCircle2, Lightbulb, Zap, Lock, Shield } from 'lucide-react';
import { AuditResponse } from '../types';

interface SafeCodeVerificationProps {
  auditResult: AuditResponse;
}

export const SafeCodeVerification: React.FC<SafeCodeVerificationProps> = ({ auditResult }) => {
  const { security_health_score, optional_refactoring = [] } = auditResult;

  const safetyChecklist = [
    { title: 'OWASP Top 10 Safe', desc: 'No SQL injection, XSS, broken access, or exposed credentials found.', icon: Lock },
    { title: 'CWE Top 25 Benchmarks', desc: 'Clean memory bounds, secure command execution, and safe paths.', icon: Shield },
    { title: 'Performance & Resource Safety', desc: 'No infinite loops, ReDoS catastrophic regex, or memory leaks.', icon: Zap },
    { title: 'Defensive Coding Practices', desc: 'Clean parameter binding, typed error handling, and strict inputs.', icon: CheckCircle2 },
  ];

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-5">
      {/* Banner */}
      <div className="flex flex-col sm:flex-row items-center sm:items-start gap-3.5 text-center sm:text-left">
        <div className="p-3 bg-emerald-950/60 rounded-xl border border-emerald-700/60 text-emerald-400 shrink-0">
          <ShieldCheck className="w-8 h-8" />
        </div>
        <div>
          <div className="flex items-center justify-center sm:justify-start gap-2">
            <h2 className="text-lg font-bold text-white tracking-tight">
              Code Safety Verified
            </h2>
            <span className="px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 font-mono text-xs border border-emerald-700/60 font-semibold">
              {security_health_score}/100
            </span>
          </div>
          <p className="text-xs text-slate-300 mt-0.5 leading-relaxed">
            All security checks passed. No high or critical vulnerabilities were found in this code snippet.
          </p>
        </div>
      </div>

      {/* Safety Matrix */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-1">
        {safetyChecklist.map((item, idx) => {
          const Icon = item.icon;
          return (
            <div
              key={idx}
              className="bg-slate-950/80 border border-slate-800 rounded-lg p-3 flex items-start gap-2.5"
            >
              <div className="p-1 rounded bg-emerald-950/80 text-emerald-400 border border-emerald-800/60 shrink-0 mt-0.5">
                <Icon className="w-3.5 h-3.5" />
              </div>
              <div>
                <h4 className="text-xs font-semibold text-slate-200">{item.title}</h4>
                <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">{item.desc}</p>
              </div>
            </div>
          );
        })}
      </div>

      {/* Optional Refactoring / Hardening Recommendations */}
      {optional_refactoring.length > 0 && (
        <div className="pt-2 border-t border-slate-800">
          <div className="flex items-center gap-1.5 mb-2.5">
            <Lightbulb className="w-4 h-4 text-amber-400" />
            <h3 className="text-xs font-semibold text-slate-300">
              Tips for Even Cleaner Code
            </h3>
          </div>
          <div className="space-y-1.5">
            {optional_refactoring.map((suggestion, index) => (
              <div
                key={index}
                className="bg-slate-950 border border-slate-800/80 rounded-lg p-2.5 text-xs text-slate-300 flex items-start gap-2"
              >
                <span className="font-mono text-blue-400 font-bold shrink-0">{index + 1}.</span>
                <p className="leading-relaxed">{suggestion}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
