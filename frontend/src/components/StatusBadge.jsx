import { STATUSES } from "../utils/constants";

export default function StatusBadge({ status, size = "sm" }) {
  const key = String(status || "").toUpperCase().replace(/[ -]/g, "_");
  const s = STATUSES[key];
  if (!s) return <span className="text-slate-500 text-xs">{status || "—"}</span>;

  const sizeClasses = size === "lg"
    ? "px-3 py-1.5 text-sm"
    : "px-2 py-0.5 text-xs";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-semibold tracking-wide ${s.color} ${sizeClasses}`}
    >
      <span className={`inline-block h-1.5 w-1.5 rounded-full ${s.dot}`} />
      {s.label}
    </span>
  );
}
