import React from 'react';
import { X, Check, Sliders } from 'lucide-react';

interface AuditStandardsModalProps {
  isOpen: boolean;
  onClose: () => void;
  selectedStandards: string[];
  setSelectedStandards: (standards: string[]) => void;
  strictness: string;
  setStrictness: (val: string) => void;
}

const AVAILABLE_STANDARDS = [
  {
    id: 'owasp-top-10',
    title: 'OWASP Top 10 (2021)',
    description: 'Checks for Injection (SQLi, XSS), broken auth, sensitive data exposure, and security misconfigurations.',
  },
  {
    id: 'cwe-top-25',
    title: 'CWE Top 25 Benchmarks',
    description: 'Checks for dangerous flaws like command injection, path traversal, deserialization, and memory boundary errors.',
  },
  {
    id: 'perf-antipatterns',
    title: 'Performance & Resource Bugs',
    description: 'Checks for catastrophic regular expressions (ReDoS), memory leaks, unclosed resources, and infinite loops.',
  },
  {
    id: 'secrets-credentials',
    title: 'Hardcoded Secret & Key Detection',
    description: 'Checks for committed AWS credentials, API tokens, private keys, and hardcoded passwords.',
  },
  {
    id: 'clean-code-pep8',
    title: 'Code Maintainability & Style',
    description: 'Checks for proper exception handling, clean structure, typing, and standard conventions (e.g. PEP 8).',
  },
];

export const AuditStandardsModal: React.FC<AuditStandardsModalProps> = ({
  isOpen,
  onClose,
  selectedStandards,
  setSelectedStandards,
  strictness,
  setStrictness,
}) => {
  if (!isOpen) return null;

  const toggleStandard = (title: string) => {
    if (selectedStandards.includes(title)) {
      if (selectedStandards.length > 1) {
        setSelectedStandards(selectedStandards.filter((s) => s !== title));
      }
    } else {
      setSelectedStandards([...selectedStandards, title]);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm">
      <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-lg shadow-xl overflow-hidden flex flex-col">
        {/* Modal Header */}
        <div className="px-4 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded-lg bg-blue-950 text-blue-400 border border-blue-800/60">
              <Sliders className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-white">
                Review Rules & Standards
              </h3>
              <p className="text-[11px] text-slate-400">
                Choose what security checks to run on your code
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-4 space-y-4 max-h-[70vh] overflow-y-auto">
          {/* Strictness Level */}
          <div>
            <label className="text-xs font-semibold text-slate-300 block mb-1.5">
              Strictness Level
            </label>
            <div className="grid grid-cols-3 gap-2">
              {[
                { value: 'standard', label: 'Standard', desc: 'Critical & High' },
                { value: 'strict', label: 'Strict', desc: 'Med, High, Crit' },
                { value: 'paranoid', label: 'Thorough', desc: 'All issues + Style' },
              ].map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setStrictness(opt.value)}
                  className={`p-2 rounded-lg text-left border transition-colors text-xs ${
                    strictness === opt.value
                      ? 'bg-blue-950/60 border-blue-500 text-blue-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <div className="font-semibold text-white">{opt.label}</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">{opt.desc}</div>
                </button>
              ))}
            </div>
          </div>

          {/* Standards Checklist */}
          <div>
            <label className="text-xs font-semibold text-slate-300 block mb-1.5">
              Active Security Checklists
            </label>
            <div className="space-y-2">
              {AVAILABLE_STANDARDS.map((std) => {
                const isChecked = selectedStandards.includes(std.title);
                return (
                  <div
                    key={std.id}
                    onClick={() => toggleStandard(std.title)}
                    className={`p-2.5 rounded-lg border cursor-pointer transition-colors flex items-start gap-2.5 ${
                      isChecked
                        ? 'bg-slate-800/60 border-blue-600/60'
                        : 'bg-slate-950/50 border-slate-800 opacity-60 hover:opacity-90'
                    }`}
                  >
                    <div
                      className={`w-4 h-4 rounded mt-0.5 flex items-center justify-center border transition-colors shrink-0 ${
                        isChecked
                          ? 'bg-blue-600 border-blue-500 text-white'
                          : 'border-slate-700 bg-slate-900'
                      }`}
                    >
                      {isChecked && <Check className="w-3 h-3 stroke-[3]" />}
                    </div>
                    <div className="flex-1">
                      <div className="text-xs font-semibold text-white">{std.title}</div>
                      <p className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
                        {std.description}
                      </p>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="px-4 py-3 border-t border-slate-800 bg-slate-950 flex items-center justify-between">
          <span className="text-xs text-slate-400">
            {selectedStandards.length} rules selected
          </span>
          <button
            onClick={onClose}
            className="px-3.5 py-1.5 rounded-lg text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 transition-colors shadow-sm"
          >
            Save & Close
          </button>
        </div>
      </div>
    </div>
  );
};
