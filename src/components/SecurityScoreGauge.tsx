import React from 'react';
import { ShieldCheck, ShieldAlert } from 'lucide-react';
import { AuditResponse } from '../types';

interface SecurityScoreGaugeProps {
  auditResult: AuditResponse;
}

export const SecurityScoreGauge: React.FC<SecurityScoreGaugeProps> = ({ auditResult }) => {
  const {
    project_status,
    security_health_score,
    findings_summary,
    attack_tests = [],
    executive_summary,
  } = auditResult;

  const isPass = project_status === 'PASS';

  const getScoreColor = (score: number) => {
    if (score >= 85) return { text: 'text-emerald-400', bg: 'bg-emerald-500', label: 'Production Ready' };
    if (score >= 60) return { text: 'text-amber-400', bg: 'bg-amber-500', label: 'Needs Remediation' };
    return { text: 'text-rose-400', bg: 'bg-rose-500', label: 'High Risk' };
  };

  const scoreInfo = getScoreColor(security_health_score);
  const breachedAttacks = attack_tests.filter((a) => a.status === 'VULNERABLE').length;
  const blockedAttacks = attack_tests.filter((a) => a.status === 'BLOCKED').length;

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-lg p-5">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-center">
        {/* Left: Status & Health Score */}
        <div className="lg:col-span-4 flex items-center gap-4">
          <div
            className={`w-12 h-12 rounded-lg flex items-center justify-center shrink-0 border ${
              isPass
                ? 'bg-emerald-950/50 border-emerald-800 text-emerald-400'
                : 'bg-rose-950/50 border-rose-800 text-rose-400'
            }`}
          >
            {isPass ? <ShieldCheck className="w-6 h-6" /> : <ShieldAlert className="w-6 h-6" />}
          </div>

          <div className="flex-1">
            <div className="flex items-center gap-2 text-xs">
              <span className={`font-semibold ${isPass ? 'text-emerald-400' : 'text-rose-400'}`}>
                {isPass ? 'Audit Passed' : 'Vulnerabilities Found'}
              </span>
              <span className="text-slate-500" aria-hidden="true">·</span>
              <span className="text-slate-400">{scoreInfo.label}</span>
            </div>

            <div className="mt-1 flex items-baseline gap-2 tabular-nums">
              <span className={`text-2xl font-bold font-mono ${scoreInfo.text}`}>
                {security_health_score}
              </span>
              <span className="text-xs text-slate-400">/ 100 Security Score</span>
            </div>

            <div className="w-full bg-slate-800 rounded-full h-1.5 mt-2 overflow-hidden">
              <div
                className={`h-full rounded-full transition-all duration-300 ${scoreInfo.bg}`}
                style={{ width: `${security_health_score}%` }}
              />
            </div>
          </div>
        </div>

        {/* Center: Executive Summary & Attack Telemetry */}
        <div className="lg:col-span-5 border-t lg:border-t-0 lg:border-l border-slate-800 pt-4 lg:pt-0 lg:pl-6 space-y-1.5">
          <p className="text-xs text-slate-200 leading-relaxed">
            {executive_summary ||
              (isPass
                ? 'Code passed security benchmarks with zero high or critical defects.'
                : 'Static analysis and simulated attack probes detected security defects requiring code fixes.')}
          </p>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 tabular-nums">
            <span>Attack Session: {blockedAttacks} Blocked</span>
            <span aria-hidden="true">·</span>
            <span className={breachedAttacks > 0 ? 'text-rose-400 font-medium' : 'text-slate-400'}>
              {breachedAttacks} Breached
            </span>
            <span aria-hidden="true">·</span>
            <span>OWASP Top 10 & CWE-25</span>
          </div>
        </div>

        {/* Right: Clean Tabular Findings Breakdown */}
        <div className="lg:col-span-3 border-t lg:border-t-0 lg:border-l border-slate-800 pt-4 lg:pt-0 lg:pl-6">
          <div className="text-xs font-medium text-slate-400 mb-2">Severity Breakdown</div>
          <div className="grid grid-cols-4 gap-3 text-left tabular-nums">
            <div>
              <span className="block text-xs text-rose-400 font-medium">Critical</span>
              <span className="text-lg font-bold font-mono text-white">
                {findings_summary.critical}
              </span>
            </div>
            <div>
              <span className="block text-xs text-orange-400 font-medium">High</span>
              <span className="text-lg font-bold font-mono text-white">
                {findings_summary.high}
              </span>
            </div>
            <div>
              <span className="block text-xs text-amber-400 font-medium">Medium</span>
              <span className="text-lg font-bold font-mono text-white">
                {findings_summary.medium}
              </span>
            </div>
            <div>
              <span className="block text-xs text-blue-400 font-medium">Low</span>
              <span className="text-lg font-bold font-mono text-white">
                {findings_summary.low}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
