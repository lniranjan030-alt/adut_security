import React, { useRef, useEffect } from 'react';
import {
  Play,
  RotateCcw,
  Copy,
  Check,
  Upload,
  BookOpen,
  FileCode,
  GitCommit,
  ChevronDown,
  Maximize2,
  Minimize2,
} from 'lucide-react';
import { SAMPLE_SNIPPETS, SampleSnippet } from '../types';

interface CodeEditorProps {
  code: string;
  setCode: (code: string) => void;
  language: string;
  setLanguage: (lang: string) => void;
  inputMode: 'snippet' | 'diff';
  setInputMode: (mode: 'snippet' | 'diff') => void;
  onAudit: () => void;
  isLoading: boolean;
  activeLineNumber?: number | null;
  onSelectSample: (sample: SampleSnippet) => void;
}

const LANGUAGES = [
  { value: 'python', label: 'Python (Flask / Django / FastAPI)' },
  { value: 'javascript', label: 'JavaScript (Node.js / Express / React)' },
  { value: 'typescript', label: 'TypeScript (Strict / Next.js / API)' },
  { value: 'go', label: 'Go (Golang / Gin / Gorm)' },
  { value: 'java', label: 'Java (Spring Boot / Maven / Jakarta)' },
  { value: 'rust', label: 'Rust (Cargo / Actix / Tokio)' },
  { value: 'cpp', label: 'C / C++ (POSIX / Memory Safety)' },
  { value: 'php', label: 'PHP (Laravel / Symfony / Core)' },
  { value: 'sql', label: 'SQL (Postgres / MySQL / SQLite)' },
  { value: 'bash', label: 'Bash / Shell Script' },
  { value: 'solidity', label: 'Solidity (EVM Smart Contract)' },
];

export const CodeEditor: React.FC<CodeEditorProps> = ({
  code,
  setCode,
  language,
  setLanguage,
  inputMode,
  setInputMode,
  onAudit,
  isLoading,
  activeLineNumber,
  onSelectSample,
}) => {
  const [copied, setCopied] = React.useState(false);
  const [samplesOpen, setSamplesOpen] = React.useState(false);
  const [isExpanded, setIsExpanded] = React.useState(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const gutterRef = useRef<HTMLDivElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const lines = code.split('\n');
  const lineCount = lines.length;

  const handleCopy = () => {
    navigator.clipboard.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleClear = () => {
    setCode('');
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (event) => {
      const content = event.target?.result as string;
      if (content) {
        setCode(content);
        const ext = file.name.split('.').pop()?.toLowerCase();
        if (ext === 'py') setLanguage('python');
        else if (ext === 'js' || ext === 'jsx') setLanguage('javascript');
        else if (ext === 'ts' || ext === 'tsx') setLanguage('typescript');
        else if (ext === 'go') setLanguage('go');
        else if (ext === 'java') setLanguage('java');
        else if (ext === 'rs') setLanguage('rust');
        else if (ext === 'cpp' || ext === 'c' || ext === 'h') setLanguage('cpp');
        else if (ext === 'php') setLanguage('php');
        else if (ext === 'sql') setLanguage('sql');
        else if (ext === 'sh') setLanguage('bash');
        else if (ext === 'sol') setLanguage('solidity');
        else if (ext === 'diff' || ext === 'patch') setInputMode('diff');
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  useEffect(() => {
    if (activeLineNumber && textareaRef.current) {
      const lineHeight = 22;
      const scrollPos = Math.max(0, (activeLineNumber - 3) * lineHeight);
      textareaRef.current.scrollTop = scrollPos;
      if (gutterRef.current) {
        gutterRef.current.scrollTop = scrollPos;
      }
    }
  }, [activeLineNumber]);

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-hidden flex flex-col">
      {/* Top Toolbar */}
      <div className="border-b border-slate-800 px-4 py-3 bg-slate-950/60 flex flex-wrap items-center justify-between gap-3">
        {/* Left: Input Mode & Language */}
        <div className="flex items-center flex-wrap gap-2">
          <div className="inline-flex rounded-lg p-1 bg-slate-950 border border-slate-800 text-xs">
            <button
              type="button"
              onClick={() => setInputMode('snippet')}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                inputMode === 'snippet'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <FileCode className="w-3.5 h-3.5" />
              Source Code
            </button>
            <button
              type="button"
              onClick={() => setInputMode('diff')}
              className={`flex items-center gap-1.5 px-3 py-1 rounded-md font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                inputMode === 'diff'
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <GitCommit className="w-3.5 h-3.5" />
              Git Diff / Patch
            </button>
          </div>

          <div className="relative">
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value)}
              className="appearance-none bg-slate-950 text-xs text-slate-200 font-mono py-1.5 pl-3 pr-8 rounded-lg border border-slate-800 focus:outline-none focus:border-blue-500 transition-colors cursor-pointer"
            >
              {LANGUAGES.map((lang) => (
                <option key={lang.value} value={lang.value}>
                  {lang.label}
                </option>
              ))}
            </select>
            <ChevronDown className="w-3.5 h-3.5 text-slate-400 absolute right-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          </div>
        </div>

        {/* Right: Samples dropdown, File upload, Copy, Clear */}
        <div className="flex items-center flex-wrap gap-2">
          <div className="relative">
            <button
              type="button"
              onClick={() => setSamplesOpen(!samplesOpen)}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <BookOpen className="w-3.5 h-3.5 text-blue-400" />
              <span>Load Benchmark Sample</span>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
            </button>

            {samplesOpen && (
              <div className="absolute right-0 mt-1 w-80 bg-slate-900 border border-slate-800 rounded-lg shadow-xl p-2 z-50">
                <div className="px-2 py-1.5 text-xs font-semibold text-slate-300 border-b border-slate-800 mb-1 flex items-center justify-between">
                  <span>Benchmark Test Cases</span>
                  <span className="text-slate-400 font-normal">OWASP / CWE</span>
                </div>
                <div className="space-y-1 max-h-72 overflow-y-auto">
                  {SAMPLE_SNIPPETS.map((sample) => (
                    <button
                      type="button"
                      key={sample.id}
                      onClick={() => {
                        onSelectSample(sample);
                        setSamplesOpen(false);
                      }}
                      className="w-full text-left p-2 rounded-md hover:bg-slate-800 transition-colors text-xs flex flex-col gap-0.5 cursor-pointer"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-200">
                          {sample.title}
                        </span>
                        <span
                          className={`text-xs font-mono font-semibold ${
                            sample.expectedStatus === 'FAIL'
                              ? 'text-rose-400'
                              : 'text-emerald-400'
                          }`}
                        >
                          {sample.expectedStatus}
                        </span>
                      </div>
                      <span className="text-xs text-slate-400 line-clamp-1">
                        {sample.expectedFlaws}
                      </span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>

          <input
            type="file"
            ref={fileInputRef}
            onChange={handleFileUpload}
            className="hidden"
            accept=".py,.js,.ts,.tsx,.jsx,.go,.java,.rs,.cpp,.c,.h,.php,.sql,.sh,.diff,.patch,.txt"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="px-2.5 py-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-800 transition-colors text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" />
            <span>Upload File</span>
          </button>

          <button
            type="button"
            onClick={() => setIsExpanded(!isExpanded)}
            className="px-2.5 py-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-800 transition-colors text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isExpanded ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
            <span>{isExpanded ? 'Compact' : 'Expand'}</span>
          </button>

          <button
            type="button"
            onClick={handleCopy}
            className="px-2.5 py-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 border border-slate-800 transition-colors text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>

          <button
            type="button"
            onClick={handleClear}
            title="Clear Editor"
            className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-slate-800 border border-slate-800 transition-colors text-xs cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Code Area with Line Numbers & Active Line Highlighting */}
      <div className={`relative ${isExpanded ? 'h-[620px]' : 'h-[400px]'} flex overflow-hidden font-mono text-[13px] leading-[22px] bg-slate-950 transition-all duration-200`}>
        <div
          ref={gutterRef}
          className="w-12 bg-slate-950 text-slate-500 select-none py-3 text-right pr-3 font-mono text-xs border-r border-slate-800/80 overflow-hidden shrink-0 flex flex-col tabular-nums"
          aria-hidden="true"
        >
          {Array.from({ length: Math.max(lineCount, 30) }).map((_, idx) => {
            const lineNum = idx + 1;
            const isHighlight = activeLineNumber === lineNum;
            return (
              <div
                key={idx}
                className={`h-[22px] flex items-center justify-end ${
                  isHighlight ? 'text-rose-400 font-bold bg-rose-950/40 -mr-3 pr-3' : ''
                }`}
              >
                {lineNum}
              </div>
            );
          })}
        </div>

        <div className="relative flex-1 h-full overflow-hidden">
          {activeLineNumber && (
            <div
              className="absolute left-0 right-0 bg-rose-500/15 border-y border-rose-500/40 pointer-events-none transition-all duration-200 z-10"
              style={{
                top: `${(activeLineNumber - 1) * 22 + 12}px`,
                height: '22px',
              }}
            />
          )}

          <textarea
            ref={textareaRef}
            value={code}
            onChange={(e) => setCode(e.target.value)}
            onScroll={(e) => {
              if (gutterRef.current) {
                gutterRef.current.scrollTop = e.currentTarget.scrollTop;
              }
            }}
            rows={20}
            placeholder="Paste source code or git diff here to run static analysis and attack simulations..."
            className="w-full h-full p-3 font-mono text-xs md:text-[13px] leading-[22px] text-slate-100 bg-transparent resize-none focus:outline-none placeholder-slate-600 selection:bg-blue-500/30 selection:text-blue-200 overflow-auto whitespace-pre tab-4 block"
            spellCheck={false}
          />
        </div>
      </div>

      {/* Bottom Action Footer */}
      <div className="border-t border-slate-800 px-4 py-3 bg-slate-950/80 flex items-center justify-between gap-4">
        <div className="flex items-center gap-2 text-xs font-mono text-slate-400 tabular-nums">
          <span>{lineCount} lines</span>
          <span aria-hidden="true">·</span>
          <span>{code.length} chars</span>
          {activeLineNumber && (
            <>
              <span aria-hidden="true">·</span>
              <span className="text-rose-400 font-semibold">
                Targeting Line {activeLineNumber}
              </span>
            </>
          )}
        </div>

        <button
          type="button"
          onClick={onAudit}
          disabled={isLoading || !code.trim()}
          className="flex items-center gap-2 px-4 py-2 rounded-lg font-semibold text-xs text-white bg-blue-600 hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          {isLoading ? (
            <>
              <div className="w-3.5 h-3.5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
              <span>Scanning & Running Attack Probes...</span>
            </>
          ) : (
            <>
              <Play className="w-3.5 h-3.5 fill-white" />
              <span>Run Security Scan & Attack Tests</span>
            </>
          )}
        </button>
      </div>
    </div>
  );
};
