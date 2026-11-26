import { useState, useEffect } from "react";
import { useParams, Link } from "react-router-dom";
import {
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  Bluetooth,
  Smartphone,
  Bug,
  FileText,
  Download,
  Clock,
  Cpu,
  Loader2,
  AlertTriangle,
} from "lucide-react";
import { useApi } from "../hooks/useApi";
import { CVE_DATA } from "../utils/constants";
import StatusBadge from "./StatusBadge";

function Section({ title, icon: Icon, children, defaultOpen = true }) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="overflow-hidden rounded-xl border border-slate-700/50 bg-slate-800/60">
      <button
        onClick={() => setOpen(!open)}
        className="flex w-full items-center gap-3 px-5 py-4 text-left transition-colors hover:bg-slate-700/30"
      >
        {Icon && <Icon className="h-4 w-4 shrink-0 text-blue-400" />}
        <span className="flex-1 text-sm font-semibold text-white">{title}</span>
        {open ? (
          <ChevronDown className="h-4 w-4 text-slate-400" />
        ) : (
          <ChevronRight className="h-4 w-4 text-slate-400" />
        )}
      </button>
      {open && <div className="border-t border-slate-700/50 px-5 py-4">{children}</div>}
    </div>
  );
}

function Field({ label, value, mono = false }) {
  return (
    <div className="flex justify-between py-1.5">
      <span className="text-sm text-slate-400">{label}</span>
      <span className={`text-sm text-slate-200 ${mono ? "font-mono" : ""}`}>
        {value || "—"}
      </span>
    </div>
  );
}

function CveResultCard({ result }) {
  const cve = CVE_DATA[result.cve_id];
  const reasons = (result.details || "").split("; ").filter(Boolean);
  return (
    <div className="space-y-3 rounded-lg border border-slate-600/50 bg-slate-700/30 p-4">
      <div className="flex items-center justify-between">
        <div>
          <span className="font-mono text-sm font-semibold text-white">
            {result.cve_id}
          </span>
          <p className="mt-0.5 text-xs text-slate-400">{cve?.title || ""}</p>
        </div>
        <StatusBadge status={result.status} />
      </div>
      {reasons.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
          {reasons.map((r, i) => (
            <li key={i}>{r}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

const TERMINAL = ["completed", "failed"];

export default function AssessmentReport() {
  const { id } = useParams();
  const { get } = useApi();
  const [r, setR] = useState(null);
  const [missing, setMissing] = useState(false);

  useEffect(() => {
    let alive = true;
    let timer;
    const load = async () => {
      const data = await get(`/assessments/${id}`);
      if (!alive) return;
      if (!data) {
        setMissing(true);
        return;
      }
      setR(data);
      // Keep refreshing while the assessment is still running
      if (!TERMINAL.includes(data.status)) timer = setTimeout(load, 2000);
    };
    load();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [id, get]);

  const openReport = async (fmt) => {
    const res = await get(`/assessments/${id}/report/${fmt}`);
    if (res?.file_path) {
      window.open(`/report-files/${res.file_path.split("/").pop()}`, "_blank");
    }
  };

  if (missing) {
    return (
      <div className="mx-auto max-w-xl space-y-3 py-20 text-center">
        <AlertTriangle className="mx-auto h-8 w-8 text-yellow-400" />
        <p className="text-white">Assessment not found</p>
        <p className="font-mono text-xs text-slate-500">{id}</p>
        <Link to="/" className="text-sm text-blue-400 hover:text-blue-300">
          Back to Dashboard
        </Link>
      </div>
    );
  }

  if (!r) {
    return (
      <div className="flex items-center justify-center py-20">
        <Loader2 className="h-8 w-8 animate-spin text-blue-400" />
      </div>
    );
  }

  const running = !TERMINAL.includes(r.status);
  const discovery = r.results_json ? safeParse(r.results_json)?.discovery : null;

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div className="flex items-start justify-between">
        <div>
          <Link
            to="/"
            className="mb-2 inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200"
          >
            <ArrowLeft className="h-3 w-3" /> Back to Dashboard
          </Link>
          <h2 className="text-2xl font-bold text-white">Assessment Report</h2>
          <p className="mt-1 font-mono text-sm text-slate-400">{r.id}</p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={() => openReport("json")}
            disabled={running}
            className="flex items-center gap-1.5 rounded-lg border border-slate-600 px-3 py-1.5 text-xs text-slate-300 transition-colors hover:bg-slate-700 disabled:opacity-40"
          >
            <Download className="h-3 w-3" /> JSON
          </button>
          <button
            onClick={() => openReport("html")}
            disabled={running}
            className="flex items-center gap-1.5 rounded-lg border border-slate-600 px-3 py-1.5 text-xs text-slate-300 transition-colors hover:bg-slate-700 disabled:opacity-40"
          >
            <FileText className="h-3 w-3" /> HTML
          </button>
        </div>
      </div>

      {running && (
        <div className="flex items-center gap-3 rounded-xl border border-blue-500/30 bg-blue-600/10 p-4 text-sm text-blue-200">
          <Loader2 className="h-4 w-4 animate-spin" />
          Assessment running… a Bluetooth scan can take up to 30 seconds.
        </div>
      )}
      {r.status === "failed" && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
          Assessment failed: <span className="font-mono">{r.error || "unknown error"}</span>
        </div>
      )}

      <Section title="Target Device" icon={Bluetooth}>
        <div className="grid gap-x-8 gap-y-1 sm:grid-cols-2">
          <Field label="MAC Address" value={r.target_mac} mono />
          <Field label="Device Name" value={r.device_name} />
          <Field
            label="Seen in Bluetooth scan"
            value={
              discovery == null
                ? r.mode === "analysis" || r.mode === "reproduction"
                  ? "Not scanned in this mode"
                  : running
                  ? "…"
                  : "—"
                : discovery.found
                ? "Yes"
                : "No (adapter missing, or device not discoverable)"
            }
          />
        </div>
      </Section>

      <Section title="Android Information (as entered)" icon={Smartphone}>
        <div className="grid gap-x-8 gap-y-1 sm:grid-cols-2">
          <Field label="Android Version" value={r.android_version} />
          <Field label="Security Patch Level" value={r.patch_level} mono />
        </div>
      </Section>

      <Section title="Assessment Details" icon={Clock}>
        <div className="grid gap-x-8 gap-y-1 sm:grid-cols-2">
          <Field label="Mode" value={r.mode} />
          <Field label="Status" value={r.status} />
          <Field label="Started" value={r.started_at && new Date(r.started_at).toLocaleString()} />
          <Field label="Finished" value={r.finished_at && new Date(r.finished_at).toLocaleString()} />
        </div>
      </Section>

      <Section title="CVE Applicability" icon={Bug}>
        {r.cve_results?.length ? (
          <div className="space-y-4">
            {r.cve_results.map((c) => (
              <CveResultCard key={c.id} result={c} />
            ))}
            <p className="text-xs text-slate-500">
              Based on the Android version and patch level above. Nothing was
              verified on the device itself.
            </p>
          </div>
        ) : (
          <p className="text-sm text-slate-500">
            {running ? "Pending…" : "No CVE results (mode did not include analysis)."}
          </p>
        )}
      </Section>

      <Section title="Reproduction Harness (synthetic inputs)" icon={Cpu} defaultOpen={false}>
        {r.harness_runs?.length ? (
          <div className="space-y-2">
            {r.harness_runs.map((h) => (
              <div
                key={h.id}
                className="flex items-center justify-between rounded-md bg-slate-700/30 p-3 text-sm"
              >
                <span className="font-mono text-xs text-slate-300">
                  {h.cve_id} · {h.test_name}
                </span>
                <span className={h.passed ? "text-green-400" : "text-red-400"}>
                  {h.passed ? "passed" : "failed"}
                </span>
              </div>
            ))}
            <p className="text-xs text-slate-500">
              These tests exercise the bug logic in C with made-up inputs. They
              say nothing about whether the target device is affected.
            </p>
          </div>
        ) : (
          <p className="text-sm text-slate-500">No harness runs recorded.</p>
        )}
      </Section>
    </div>
  );
}

function safeParse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}
