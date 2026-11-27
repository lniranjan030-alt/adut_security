import React from 'react';

interface HeaderProps {
  activeTab: 'attacks' | 'diagnostics' | 'report' | 'json';
  onSelectTab: (tab: 'attacks' | 'diagnostics' | 'report' | 'json') => void;
  onOpenStandards: () => void;
  onRunAudit: () => void;
  isLoading: boolean;
}

export const Header: React.FC<HeaderProps> = ({
  activeTab,
  onSelectTab,
  onOpenStandards,
  onRunAudit,
  isLoading,
}) => {
  return (
    <header className="border-b border-slate-800 bg-slate-900 sticky top-0 z-40">
      <div className="max-w-7xl mx-auto px-6 py-4 flex items-center justify-between gap-8">
        {/* Zone 1: Single text element wordmark */}
        <a
          href="#top"
          className="text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0"
        >
          CodeSec Auditor
        </a>

        {/* Zone 2: 4–5 concise single-line text navigation links */}
        <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-300">
          <a
            href="#editor-section"
            className="hover:text-white hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0"
          >
            Code Editor
          </a>
          <button
            type="button"
            onClick={() => {
              onSelectTab('attacks');
              document.getElementById('results-section')?.scrollIntoView({ behavior: 'smooth' });
            }}
            className={`hover:text-white hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeTab === 'attacks' ? 'text-white underline' : ''
            }`}
          >
            Attack Session
          </button>
          <button
            type="button"
            onClick={() => {
              onSelectTab('diagnostics');
              document.getElementById('results-section')?.scrollIntoView({ behavior: 'smooth' });
            }}
            className={`hover:text-white hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeTab === 'diagnostics' ? 'text-white underline' : ''
            }`}
          >
            Vulnerabilities
          </button>
          <button
            type="button"
            onClick={() => {
              onSelectTab('report');
              document.getElementById('results-section')?.scrollIntoView({ behavior: 'smooth' });
            }}
            className={`hover:text-white hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeTab === 'report' ? 'text-white underline' : ''
            }`}
          >
            Audit Report
          </button>
          <button
            type="button"
            onClick={onOpenStandards}
            className="hover:text-white hover:underline underline-offset-4 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Audit Rules
          </button>
        </nav>

        {/* Zone 3: 1 primary action */}
        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={onRunAudit}
            disabled={isLoading}
            className="px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-lg hover:bg-blue-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isLoading ? 'Scanning Code...' : 'Run Security Scan'}
          </button>
        </div>
      </div>
    </header>
  );
};
