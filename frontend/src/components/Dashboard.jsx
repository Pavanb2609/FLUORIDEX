import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  Bluetooth,
  CheckCircle2,
  ChevronRight,
  Shield,
} from "lucide-react";
import StatusBadge from "./StatusBadge";
import { useApi } from "../hooks/useApi";
import { CVE_DATA } from "../utils/constants";

function StatCard({ icon: Icon, label, value, accent }) {
  return (
    <div className="rounded-xl border border-slate-700/50 bg-slate-800/60 p-5">
      <div className="flex items-center justify-between">
        <span className="text-sm font-medium text-slate-400">{label}</span>
        <Icon className={`h-5 w-5 ${accent}`} />
      </div>
      <p className="mt-2 text-3xl font-bold text-white">{value}</p>
    </div>
  );
}

function CveCard({ cve }) {
  return (
    <div className="rounded-xl border border-slate-700/50 bg-slate-800/60 p-5">
      <div className="flex items-center justify-between">
        <h3 className="font-mono text-sm font-bold text-white">{cve.id}</h3>
        <span
          className={`rounded-full px-2 py-0.5 text-xs font-bold ${
            cve.severity === "Critical"
              ? "bg-red-500/20 text-red-400"
              : "bg-orange-500/20 text-orange-400"
          }`}
        >
          {cve.severity} &middot; CVSS {cve.cvss}
        </span>
      </div>
      <p className="mt-3 text-xs leading-relaxed text-slate-400">
        {cve.description}
      </p>
      <div className="mt-4 grid grid-cols-2 gap-3 text-xs">
        <div>
          <span className="text-slate-500">Function</span>
          <p className="font-mono text-slate-300">{cve.function}</p>
        </div>
        <div>
          <span className="text-slate-500">Root Cause</span>
          <p className="text-slate-300">{cve.rootCause}</p>
        </div>
        <div>
          <span className="text-slate-500">CWE</span>
          <p className="font-mono text-slate-300">{cve.cwe}</p>
        </div>
        <div>
          <span className="text-slate-500">Affected</span>
          <p className="text-slate-300">
            Android {cve.affectedVersions.join(", ")}
          </p>
        </div>
      </div>
    </div>
  );
}

export default function Dashboard() {
  const { get } = useApi();
  const [assessments, setAssessments] = useState([]);

  useEffect(() => {
    get("/assessments").then((data) => {
      if (data) setAssessments(data);
    });
  }, [get]);

  const norm = (f) => String(f || "").toUpperCase().replace(/[ -]/g, "_");
  const has = (a, ...wanted) =>
    Object.values(a.findings || {}).some((f) => wanted.includes(norm(f)));
  const vulnCount = assessments.filter((a) =>
    has(a, "CONFIRMED_VULNERABLE", "POTENTIALLY_VULNERABLE")
  ).length;

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Dashboard</h2>
        <p className="mt-1 text-sm text-slate-400">
          Android Fluoride Bluetooth vulnerability research overview
        </p>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          icon={Activity}
          label="Assessments Run"
          value={assessments.length}
          accent="text-blue-400"
        />
        <StatCard
          icon={AlertTriangle}
          label="Potentially Vulnerable"
          value={vulnCount}
          accent="text-red-400"
        />
        <StatCard
          icon={Bluetooth}
          label="Devices Scanned"
          value={new Set(assessments.map((a) => a.target_mac)).size}
          accent="text-cyan-400"
        />
        <StatCard
          icon={CheckCircle2}
          label="Patched"
          value={assessments.filter((a) => has(a, "PATCHED")).length}
          accent="text-green-400"
        />
      </div>

      {/* Recent Assessments */}
      <div className="rounded-xl border border-slate-700/50 bg-slate-800/60">
        <div className="flex items-center justify-between border-b border-slate-700/50 px-5 py-4">
          <h3 className="font-semibold text-white">Recent Assessments</h3>
          <Link
            to="/assessment"
            className="flex items-center gap-1 text-xs font-medium text-blue-400 hover:text-blue-300"
          >
            New Assessment <ChevronRight className="h-3 w-3" />
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-700/50 text-left text-xs font-medium uppercase tracking-wider text-slate-500">
                <th className="px-5 py-3">Target</th>
                <th className="px-5 py-3">Device</th>
                <th className="px-5 py-3">Android</th>
                <th className="px-5 py-3">CVE-2023-40129</th>
                <th className="px-5 py-3">CVE-2023-35673</th>
                <th className="px-5 py-3">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-700/30">
              {assessments.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-slate-500">
                    No assessments yet — start one with “New Assessment”.
                  </td>
                </tr>
              )}
              {assessments.map((a) => (
                <tr key={a.id} className="hover:bg-slate-800/80">
                  <td className="whitespace-nowrap px-5 py-3 font-mono text-xs text-slate-300">
                    <Link to={`/assessment/${a.id}`} className="hover:text-blue-300">{a.target_mac}</Link>
                  </td>
                  <td className="px-5 py-3 text-slate-300">
                    {a.device_name || "—"}
                  </td>
                  <td className="px-5 py-3 text-slate-400">
                    {a.android_version || "—"}
                  </td>
                  <td className="px-5 py-3">
                    {a.findings?.["CVE-2023-40129"] ? (
                      <StatusBadge status={a.findings["CVE-2023-40129"]} />
                    ) : (
                      <span className="text-xs text-slate-500">{a.status}</span>
                    )}
                  </td>
                  <td className="px-5 py-3">
                    {a.findings?.["CVE-2023-35673"] ? (
                      <StatusBadge status={a.findings["CVE-2023-35673"]} />
                    ) : (
                      <span className="text-xs text-slate-500">{a.status}</span>
                    )}
                  </td>
                  <td className="whitespace-nowrap px-5 py-3 text-xs text-slate-500">
                    {a.started_at ? new Date(a.started_at).toLocaleDateString() : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* CVE Coverage */}
      <div>
        <h3 className="mb-4 flex items-center gap-2 font-semibold text-white">
          <Shield className="h-4 w-4 text-blue-400" />
          CVE Coverage
        </h3>
        <div className="grid gap-4 md:grid-cols-2">
          <CveCard cve={CVE_DATA["CVE-2023-40129"]} />
          <CveCard cve={CVE_DATA["CVE-2023-35673"]} />
        </div>
      </div>
    </div>
  );
}
