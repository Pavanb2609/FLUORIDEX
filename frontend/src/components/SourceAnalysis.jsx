import { useState } from "react";
import {
  FolderTree,
  FileCode2,
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  ChevronDown,
  Search,
  GitCompare,
  Loader2,
} from "lucide-react";
import { useApi } from "../hooks/useApi";
import { MOCK_SOURCE_FILES, MOCK_VULNERABLE_CODE, MOCK_PATCHED_CODE } from "../utils/constants";

function FileTree({ files, selected, onSelect }) {
  const grouped = {};
  files.forEach((f) => {
    const dir = f.path.split("/").slice(0, -1).join("/");
    if (!grouped[dir]) grouped[dir] = [];
    grouped[dir].push(f);
  });

  const [expanded, setExpanded] = useState(
    Object.fromEntries(Object.keys(grouped).map((k) => [k, true]))
  );

  return (
    <div className="space-y-1">
      {Object.entries(grouped).map(([dir, dirFiles]) => (
        <div key={dir}>
          <button
            onClick={() =>
              setExpanded((e) => ({ ...e, [dir]: !e[dir] }))
            }
            className="flex w-full items-center gap-1.5 rounded px-2 py-1 text-xs text-slate-400 hover:text-slate-200 hover:bg-slate-700/40"
          >
            {expanded[dir] ? (
              <ChevronDown className="h-3 w-3" />
            ) : (
              <ChevronRight className="h-3 w-3" />
            )}
            <FolderTree className="h-3 w-3" />
            <span className="truncate">{dir}</span>
          </button>
          {expanded[dir] &&
            dirFiles.map((f) => (
              <button
                key={f.path}
                onClick={() => onSelect(f)}
                className={`ml-5 flex w-full items-center gap-1.5 rounded px-2 py-1 text-xs transition-colors ${
                  selected?.path === f.path
                    ? "bg-blue-600/20 text-blue-300"
                    : "text-slate-300 hover:bg-slate-700/40"
                }`}
              >
                <FileCode2 className="h-3 w-3 shrink-0" />
                <span className="truncate">
                  {f.path.split("/").pop()}
                </span>
                {f.issues > 0 && (
                  <span className="ml-auto rounded-full bg-red-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-red-400">
                    {f.issues}
                  </span>
                )}
              </button>
            ))}
        </div>
      ))}
    </div>
  );
}

function CodeViewer({ code, annotations }) {
  const lines = code.split("\n");
  return (
    <div className="text-xs font-mono">
      {lines.map((line, i) => {
        const lineNum = i + 1;
        const ann = annotations?.find((a) => a.line === lineNum);
        return (
          <div key={i}>
            <div
              className={`flex ${
                ann
                  ? "bg-red-500/10 border-l-2 border-red-500"
                  : "border-l-2 border-transparent"
              }`}
            >
              <span className="w-10 shrink-0 select-none pr-3 text-right text-slate-600">
                {lineNum}
              </span>
              {/* Long C lines (comments especially) wrap instead of forcing
                  the whole viewer to scroll sideways and hide the line
                  numbers off-screen. */}
              <pre className="min-w-0 flex-1 whitespace-pre-wrap break-words text-slate-300">
                {line}
              </pre>
            </div>
            {ann && (
              <div className="ml-10 flex items-start gap-2 bg-red-500/5 px-3 py-1.5 border-l-2 border-red-500">
                <AlertTriangle className="h-3 w-3 text-red-400 shrink-0 mt-0.5" />
                <div>
                  <span className="text-xs font-semibold text-red-400">
                    {ann.cve}
                  </span>
                  <p className="text-xs text-slate-400">{ann.message}</p>
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

export default function SourceAnalysis() {
  const { get, loading } = useApi();
  const [files] = useState(MOCK_SOURCE_FILES);
  const [selected, setSelected] = useState(files[0] || null);
  const [view, setView] = useState("vulnerable"); // vulnerable | patched | diff
  const [searchPath, setSearchPath] = useState("");

  const filteredFiles = searchPath
    ? files.filter((f) =>
        f.path.toLowerCase().includes(searchPath.toLowerCase())
      )
    : files;

  const annotations = [
    {
      line: 42,
      cve: "CVE-2023-40129",
      message:
        "Integer underflow: len = attr_value.len - (total_len - mtu) wraps uint16_t when total_len > mtu + attr_value.len",
    },
    {
      line: 55,
      cve: "CVE-2023-35673",
      message:
        "Integer overflow: EATT TX MTU (0xFFEB) causes uint16_t size-tracking overflow when fixed-length offset appended",
    },
  ];

  const code =
    view === "vulnerable" ? MOCK_VULNERABLE_CODE : MOCK_PATCHED_CODE;

  return (
    <div className="flex h-[calc(100vh-5rem)] gap-4">
      {/* Left — file tree */}
      <div className="w-64 shrink-0 overflow-y-auto rounded-xl border border-slate-700/50 bg-slate-800/60">
        <div className="sticky top-0 z-10 bg-slate-800/95 border-b border-slate-700/50 p-3">
          <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            AOSP Source Files
          </h3>
          <div className="relative">
            <Search className="absolute left-2 top-1/2 h-3 w-3 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={searchPath}
              onChange={(e) => setSearchPath(e.target.value)}
              placeholder="Filter files..."
              className="w-full rounded-md border border-slate-600 bg-slate-700 pl-7 pr-2 py-1.5 text-xs text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>
        </div>
        <div className="p-2">
          <FileTree
            files={filteredFiles}
            selected={selected}
            onSelect={setSelected}
          />
        </div>
      </div>

      {/* Right — code viewer */}
      <div className="flex-1 overflow-hidden rounded-xl border border-slate-700/50 bg-slate-800/60 flex flex-col">
        {/* Toolbar */}
        <div className="flex items-center justify-between border-b border-slate-700/50 px-4 py-2">
          <div className="flex items-center gap-2">
            <FileCode2 className="h-4 w-4 text-blue-400" />
            <span className="font-mono text-xs text-slate-300 truncate max-w-md">
              {selected?.path || "No file selected"}
            </span>
          </div>
          <div className="flex rounded-lg border border-slate-600 overflow-hidden">
            <button
              onClick={() => setView("vulnerable")}
              className={`flex items-center gap-1 px-3 py-1 text-xs transition-colors ${
                view === "vulnerable"
                  ? "bg-red-600/20 text-red-400"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <AlertTriangle className="h-3 w-3" />
              Vulnerable
            </button>
            <button
              onClick={() => setView("patched")}
              className={`flex items-center gap-1 border-l border-slate-600 px-3 py-1 text-xs transition-colors ${
                view === "patched"
                  ? "bg-green-600/20 text-green-400"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <CheckCircle2 className="h-3 w-3" />
              Patched
            </button>
            <button
              onClick={() => setView("diff")}
              className={`flex items-center gap-1 border-l border-slate-600 px-3 py-1 text-xs transition-colors ${
                view === "diff"
                  ? "bg-blue-600/20 text-blue-400"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <GitCompare className="h-3 w-3" />
              Diff
            </button>
          </div>
        </div>

        {/* Code area */}
        <div className="flex-1 overflow-y-auto p-4">
          {selected ? (
            view === "diff" ? (
              <div className="space-y-4">
                <div className="rounded-lg border border-red-500/30 bg-red-500/5 p-4">
                  <span className="text-xs font-semibold text-red-400 mb-2 block">
                    — Vulnerable (before patch)
                  </span>
                  <CodeViewer code={MOCK_VULNERABLE_CODE} annotations={annotations} />
                </div>
                <div className="rounded-lg border border-green-500/30 bg-green-500/5 p-4">
                  <span className="text-xs font-semibold text-green-400 mb-2 block">
                    + Patched (after patch)
                  </span>
                  <CodeViewer code={MOCK_PATCHED_CODE} annotations={[]} />
                </div>
              </div>
            ) : (
              <CodeViewer
                code={code}
                annotations={view === "vulnerable" ? annotations : []}
              />
            )
          ) : (
            <div className="flex h-full items-center justify-center text-sm text-slate-500">
              Select a file from the tree to view
            </div>
          )}
        </div>

        {/* Footer — file stats */}
        {selected && (
          <div className="flex items-center gap-4 border-t border-slate-700/50 px-4 py-2 text-xs text-slate-500">
            <span>{selected.language}</span>
            <span>{selected.lines} lines</span>
            {selected.issues > 0 && (
              <span className="text-red-400">
                {selected.issues} vulnerability annotation{selected.issues > 1 ? "s" : ""}
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
