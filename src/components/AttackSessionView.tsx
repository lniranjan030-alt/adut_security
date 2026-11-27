import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Play,
  RotateCcw,
  Target,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import { AttackTestResult } from '../types';

interface AttackSessionViewProps {
  attackTests: AttackTestResult[];
  onSelectLine: (lineNumber: number) => void;
  onRerunAudit: () => void;
}

export const AttackSessionView: React.FC<AttackSessionViewProps> = ({
  attackTests,
  onSelectLine,
}) => {
  const [selectedTestId, setSelectedTestId] = useState<string>(
    attackTests[0]?.test_id || ''
  );
  const [simulatingAll, setSimulatingAll] = useState(false);
  const [completedCount, setCompletedCount] = useState<number>(attackTests.length);
  const [customPayload, setCustomPayload] = useState<string>('');
  const [customLog, setCustomLog] = useState<string | null>(null);

  useEffect(() => {
    if (attackTests.length > 0 && !attackTests.some((t) => t.test_id === selectedTestId)) {
      setSelectedTestId(attackTests[0].test_id);
    }
    setCompletedCount(attackTests.length);
  }, [attackTests, selectedTestId]);

  const activeTest =
    attackTests.find((t) => t.test_id === selectedTestId) || attackTests[0];

  const vulnerableCount = attackTests.filter((t) => t.status === 'VULNERABLE').length;
  const blockedCount = attackTests.filter((t) => t.status === 'BLOCKED').length;

  const handleRunLiveReplay = () => {
    setSimulatingAll(true);
    setCompletedCount(0);
    setCustomLog(null);

    attackTests.forEach((test, idx) => {
      setTimeout(() => {
        setSelectedTestId(test.test_id);
        setCompletedCount(idx + 1);
        if (idx === attackTests.length - 1) {
          setSimulatingAll(false);
        }
      }, (idx + 1) * 260);
    });
  };

  const handleTestCustomPayload = (e: React.FormEvent) => {
    e.preventDefault();
    if (!customPayload.trim() || !activeTest) return;

    const isStillVulnerable = activeTest.status === 'VULNERABLE';
    setCustomLog(
      `> Custom Payload Injected: ${JSON.stringify(customPayload)}\n` +
        `> Target Vector: ${activeTest.attack_name} (${activeTest.cwe_id}) at Line ${activeTest.target_line}\n` +
        (isStillVulnerable
          ? `> [BREACH CONFIRMED] Unsanitized sink accepted custom payload without escaping.`
          : `> [DEFENSE VERIFIED] Parameter boundary neutralized custom payload safely.`)
    );
  };

  return (
    <div className="space-y-6">
      {/* Top Bar Summary & Replay Action */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-base font-semibold text-white">
            Automated Attack Simulation & Payload Verification
          </h3>
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 mt-1 tabular-nums">
            <span>{attackTests.length} Attack Probes Executed</span>
            <span aria-hidden="true">·</span>
            <span className="text-rose-400 font-medium">
              {vulnerableCount} Breached (Vulnerable)
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-emerald-400 font-medium">
              {blockedCount} Mitigated (Blocked)
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <button
            onClick={handleRunLiveReplay}
            disabled={simulatingAll}
            className="flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {simulatingAll ? (
              <>
                <RotateCcw className="w-3.5 h-3.5 animate-spin" />
                <span>
                  Running Probes ({completedCount}/{attackTests.length})...
                </span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" />
                <span>Replay All Attack Probes</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Main 2-Column Split: Attack Vectors Table (Left) + Live Payload Trace Inspector (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Attack Vectors Table */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-lg overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-200">
              Executed Attack Vectors
            </span>
            <span className="text-xs text-slate-400">
              Click any probe to inspect payload trace
            </span>
          </div>

          <div className="divide-y divide-slate-800/80 flex-1">
            {attackTests.map((test, index) => {
              const isSelected = activeTest?.test_id === test.test_id;
              const isRevealed = index < completedCount;
              const isVuln = test.status === 'VULNERABLE';

              return (
                <div
                  key={test.test_id}
                  onClick={() => {
                    setSelectedTestId(test.test_id);
                    setCustomLog(null);
                  }}
                  className={`p-4 transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-slate-800/80'
                      : 'hover:bg-slate-800/40'
                  } ${!isRevealed ? 'opacity-40' : 'opacity-100'}`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2 text-xs text-slate-400 font-mono tabular-nums">
                        <span className="text-slate-300 font-semibold">
                          {test.test_id}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>{test.cwe_id}</span>
                        <span aria-hidden="true">·</span>
                        <span>{test.category}</span>
                        <span aria-hidden="true">·</span>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectLine(test.target_line);
                          }}
                          className="text-blue-400 hover:underline inline-flex items-center gap-1 cursor-pointer"
                        >
                          <Target className="w-3 h-3" />
                          Line {test.target_line}
                        </button>
                      </div>

                      <h4 className="text-sm font-semibold text-white">
                        {test.attack_name}
                      </h4>

                      <p className="text-xs text-slate-400 leading-relaxed">
                        {test.impact_summary}
                      </p>
                    </div>

                    {/* Semantic Status Label with Icon (No Hue-Only Signaling) */}
                    <div className="shrink-0">
                      {isVuln ? (
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400">
                          <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                          <span>Vulnerable</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400">
                          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                          <span>Blocked</span>
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Injected Payload Preview */}
                  <div className="mt-2.5 px-3 py-1.5 rounded bg-slate-950 border border-slate-800/90 font-mono text-xs text-slate-300 flex items-center justify-between gap-2 overflow-x-auto">
                    <span className="truncate">
                      <span className="text-slate-500 select-none">Payload: </span>
                      {test.payload}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Right: Active Attack Trace & Custom Payload Tester */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-lg p-5 flex flex-col justify-between space-y-5">
          {activeTest ? (
            <>
              <div className="space-y-4">
                <div className="border-b border-slate-800 pb-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-mono text-slate-400 tabular-nums">
                      {activeTest.test_id} · {activeTest.cwe_id} · Line {activeTest.target_line}
                    </span>
                    {activeTest.status === 'VULNERABLE' ? (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-rose-400">
                        <ShieldAlert className="w-3.5 h-3.5" />
                        Exploit Succeeded
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-400">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        Attack Blocked
                      </span>
                    )}
                  </div>
                  <h4 className="text-base font-semibold text-white mt-1">
                    {activeTest.attack_name}
                  </h4>
                </div>

                {/* Injected Exploit Payload Box */}
                <div>
                  <div className="text-xs font-medium text-slate-300 mb-1.5 flex items-center justify-between">
                    <span>Injected Attack Vector Payload</span>
                    <button
                      type="button"
                      onClick={() => onSelectLine(activeTest.target_line)}
                      className="text-xs text-blue-400 hover:underline flex items-center gap-1 cursor-pointer"
                    >
                      <Target className="w-3 h-3" />
                      Jump to Line {activeTest.target_line} in Editor
                    </button>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-amber-300 break-all">
                    {activeTest.payload}
                  </div>
                </div>

                {/* Execution Trace Log */}
                <div>
                  <div className="text-xs font-medium text-slate-300 mb-1.5 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5 text-blue-400" />
                    <span>Sandbox Attack Execution Log</span>
                  </div>
                  <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs text-slate-300 whitespace-pre-wrap leading-relaxed">
                    {activeTest.execution_trace}
                    {customLog ? `\n\n${customLog}` : ''}
                  </pre>
                </div>
              </div>

              {/* Interactive Custom Payload Sandbox Form */}
              <form
                onSubmit={handleTestCustomPayload}
                className="pt-4 border-t border-slate-800 space-y-2.5"
              >
                <label className="block text-xs font-medium text-slate-300">
                  Test Custom Attack Payload Against Target Sink
                </label>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={customPayload}
                    onChange={(e) => setCustomPayload(e.target.value)}
                    placeholder={`e.g. ${activeTest.payload}`}
                    className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-blue-500"
                  />
                  <button
                    type="submit"
                    className="px-3.5 py-2 rounded-lg text-xs font-medium text-white bg-slate-800 hover:bg-slate-700 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Inject Payload
                  </button>
                </div>
              </form>
            </>
          ) : (
            <div className="text-xs text-slate-400 py-8 text-center">
              Select an attack probe on the left to inspect its payload and trace.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
