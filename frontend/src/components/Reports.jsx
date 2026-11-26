import { useState, useEffect } from "react";
import { Link } from "react-router-dom";
import {
  FileText,
  Download,
  Trash2,
  Eye,
  Search,
  Loader2,
  AlertCircle,
  Filter,
} from "lucide-react";
import { useApi } from "../hooks/useApi";
import StatusBadge from "./StatusBadge";

export default function Reports() {
  const { get, del, loading } = useApi();
  const [reports, setReports] = useState([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");

  useEffect(() => {
    (async () => {
      const data = await get("/reports");
      setReports(data || []);
    })();
  }, []);

  const filtered = reports.filter((r) => {
    const matchSearch =
      !search ||
      r.target_mac.toLowerCase().includes(search.toLowerCase()) ||
      r.target_name?.toLowerCase().includes(search.toLowerCase()) ||
      r.id.toLowerCase().includes(search.toLowerCase());
    const matchStatus =
      statusFilter === "all" ||
      String(r.status).toLowerCase().replace(/[ -]/g, "_") === statusFilter;
    return matchSearch && matchStatus;
  });

  const handleDelete = async (id) => {
    const res = await del(`/reports/${id}`);
    if (res) setReports((prev) => prev.filter((r) => r.report_id !== id));
  };

  const formatDate = (iso) => {
    try {
      return new Date(iso).toLocaleString();
    } catch {
      return iso;
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="flex items-center gap-2 text-2xl font-bold text-white">
          <FileText className="h-6 w-6 text-blue-400" />
          Reports
        </h2>
        <p className="mt-1 text-sm text-slate-400">
          Browse and manage assessment reports
        </p>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by MAC, name, or ID..."
            className="w-full rounded-lg border border-slate-600 bg-slate-700 pl-10 pr-4 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
          />
        </div>
        <div className="flex items-center gap-2">
          <Filter className="h-4 w-4 text-slate-400" />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-slate-600 bg-slate-700 px-3 py-2.5 text-sm text-slate-200 focus:border-blue-500 focus:outline-none"
          >
            <option value="all">All Statuses</option>
            <option value="confirmed_vulnerable">Confirmed Vulnerable</option>
            <option value="potentially_vulnerable">Potentially Vulnerable</option>
            <option value="patched">Patched</option>
            <option value="not_affected">Not Affected</option>
            <option value="inconclusive">Inconclusive</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-700/50 bg-slate-800/60">
        {loading ? (
          <div className="flex items-center justify-center py-12">
            <Loader2 className="h-6 w-6 animate-spin text-blue-400" />
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-12 text-slate-500">
            <AlertCircle className="h-8 w-8 mb-2" />
            <p className="text-sm">No reports found</p>
          </div>
        ) : (
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-700/50 text-xs uppercase tracking-wider text-slate-400">
                <th className="px-5 py-3 font-medium">ID</th>
                <th className="px-5 py-3 font-medium">Target</th>
                <th className="px-5 py-3 font-medium">Mode</th>
                <th className="px-5 py-3 font-medium">CVEs</th>
                <th className="px-5 py-3 font-medium">Status</th>
                <th className="px-5 py-3 font-medium">Date</th>
                <th className="px-5 py-3 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((r) => (
                <tr
                  key={r.report_id}
                  className="border-b border-slate-700/30 hover:bg-slate-700/20 transition-colors"
                >
                  <td className="px-5 py-3 font-mono text-xs text-slate-300">
                    {r.id}
                  </td>
                  <td className="px-5 py-3">
                    <div>
                      <span className="text-slate-200">{r.target_name || "Unknown"}</span>
                      <p className="font-mono text-xs text-slate-500">
                        {r.target_mac}
                      </p>
                    </div>
                  </td>
                  <td className="px-5 py-3">
                    <span className="rounded-md bg-slate-700 px-2 py-0.5 text-xs text-slate-300">
                      {r.mode}
                    </span>
                  </td>
                  <td className="px-5 py-3">
                    <div className="flex flex-wrap gap-1">
                      {r.cves_tested?.map((cve) => (
                        <span
                          key={cve}
                          className="font-mono text-[10px] text-slate-400"
                        >
                          {cve.replace("CVE-2023-", "")}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-5 py-3">
                    <StatusBadge status={r.status} />
                  </td>
                  <td className="px-5 py-3 text-xs text-slate-400">
                    {formatDate(r.created_at)}
                  </td>
                  <td className="px-5 py-3">
                    <div className="flex items-center justify-end gap-1">
                      <Link
                        to={`/assessment/${r.id}`}
                        className="rounded-md p-1.5 text-slate-400 hover:bg-slate-700 hover:text-blue-400 transition-colors"
                        title="View Report"
                      >
                        <Eye className="h-4 w-4" />
                      </Link>
                      <a
                        href={r.url}
                        download
                        className="rounded-md p-1.5 text-slate-400 hover:bg-slate-700 hover:text-green-400 transition-colors"
                        title={`Download ${r.format?.toUpperCase()}`}
                      >
                        <Download className="h-4 w-4" />
                      </a>
                      <button
                        onClick={() => handleDelete(r.report_id)}
                        className="rounded-md p-1.5 text-slate-400 hover:bg-slate-700 hover:text-red-400 transition-colors"
                        title="Delete"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Summary */}
      <div className="flex items-center justify-between text-xs text-slate-500">
        <span>
          {filtered.length} report{filtered.length !== 1 ? "s" : ""}
          {statusFilter !== "all" ? ` (filtered)` : ""}
        </span>
        <span>Total assessments: {reports.length}</span>
      </div>
    </div>
  );
}
