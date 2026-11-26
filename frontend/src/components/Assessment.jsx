import { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Crosshair,
  Bluetooth,
  Play,
  Loader2,
  AlertTriangle,
} from "lucide-react";
import { useApi } from "../hooks/useApi";
import { MODES, CVE_DATA } from "../utils/constants";

export default function Assessment() {
  const { post, loading, error } = useApi();
  const navigate = useNavigate();

  const [form, setForm] = useState({
    target: "",
    androidVersion: "",
    patchLevel: "",
    mode: "full",
    interface: "hci0",
    cves: { "CVE-2023-40129": true, "CVE-2023-35673": true },
    output: "json",
    verbose: false,
  });

  const [running, setRunning] = useState(false);
  const [macError, setMacError] = useState("");

  const macPattern = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;

  const validateMac = (val) => {
    if (!val) return "MAC address is required";
    if (!macPattern.test(val)) return "Format: AA:BB:CC:DD:EE:FF";
    return "";
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    const err = validateMac(form.target);
    if (err) {
      setMacError(err);
      return;
    }
    setMacError("");
    setRunning(true);

    // POST to API
    const selectedCves = Object.entries(form.cves)
      .filter(([, v]) => v)
      .map(([k]) => k);

    const result = await post("/assessments", {
      target_mac: form.target,
      mode: form.mode,
      android_version: form.androidVersion,
      patch_level: form.patchLevel,
      interface: form.interface,
      cves: selectedCves,
    });

    const id = result?.assessment_id;
    if (id) {
      navigate(`/assessment/${id}`);
      return;
    }
    setRunning(false);
  };

  const update = (key, val) => setForm((f) => ({ ...f, [key]: val }));

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h2 className="flex items-center gap-2 text-2xl font-bold text-white">
          <Crosshair className="h-6 w-6 text-blue-400" />
          New Assessment
        </h2>
        <p className="mt-1 text-sm text-slate-400">
          Configure and launch a Bluetooth vulnerability assessment
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-5">
        {/* Target */}
        <div className="rounded-xl border border-slate-700/50 bg-slate-800/60 p-5">
          <label className="mb-2 block text-sm font-semibold text-white">
            Target Device
          </label>
          <div className="flex items-center gap-3">
            <Bluetooth className="h-5 w-5 text-blue-400" />
            <input
              type="text"
              value={form.target}
              onChange={(e) => {
                update("target", e.target.value.toUpperCase());
                setMacError("");
              }}
              placeholder="AA:BB:CC:DD:EE:FF"
              className="flex-1 rounded-lg border border-slate-600 bg-slate-700 px-4 py-2.5 font-mono text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>
          {macError && (
            <p className="mt-2 flex items-center gap-1 text-xs text-red-400">
              <AlertTriangle className="h-3 w-3" />
              {macError}
            </p>
          )}
        </div>

        {/* Device software */}
        <div className="rounded-xl border border-slate-700/50 bg-slate-800/60 p-5">
          <label className="mb-1 block text-sm font-semibold text-white">
            Device software
          </label>
          <p className="mb-3 text-xs text-slate-400">
            Settings → About phone → Software information. Without both values
            the result is Inconclusive.
          </p>
          <div className="grid gap-3 sm:grid-cols-2">
            <input
              type="text"
              value={form.androidVersion}
              onChange={(e) => update("androidVersion", e.target.value)}
              placeholder="Android version (e.g. 12)"
              className="rounded-lg border border-slate-600 bg-slate-700 px-4 py-2.5 text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
            <input
              type="text"
              value={form.patchLevel}
              onChange={(e) => update("patchLevel", e.target.value)}
              placeholder="Security patch level (YYYY-MM-DD)"
              className="rounded-lg border border-slate-600 bg-slate-700 px-4 py-2.5 font-mono text-sm text-white placeholder-slate-500 focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>
        </div>

        {/* Mode */}
        <div className="rounded-xl border border-slate-700/50 bg-slate-800/60 p-5">
          <label className="mb-3 block text-sm font-semibold text-white">
            Assessment Mode
          </label>
          <div className="grid gap-2 sm:grid-cols-2">
            {MODES.map((m) => (
              <button
                key={m.value}
                type="button"
                onClick={() => update("mode", m.value)}
                className={`rounded-lg border p-3 text-left transition-colors ${
                  form.mode === m.value
                    ? "border-blue-500 bg-blue-600/20"
                    : "border-slate-600 bg-slate-700/50 hover:border-slate-500"
                }`}
              >
                <span
                  className={`text-sm font-medium ${
                    form.mode === m.value ? "text-blue-300" : "text-slate-200"
                  }`}
                >
                  {m.label}
                </span>
                <p className="mt-0.5 text-xs text-slate-400">
                  {m.description}
                </p>
              </button>
            ))}
          </div>
        </div>

        {/* Interface + CVEs */}
        <div className="grid gap-5 sm:grid-cols-2">
          <div className="rounded-xl border border-slate-700/50 bg-slate-800/60 p-5">
            <label className="mb-2 block text-sm font-semibold text-white">
              Bluetooth Interface
            </label>
            <input
              type="text"
              value={form.interface}
              onChange={(e) => update("interface", e.target.value)}
              className="w-full rounded-lg border border-slate-600 bg-slate-700 px-4 py-2.5 font-mono text-sm text-white focus:border-blue-500 focus:outline-none focus:ring-1 focus:ring-blue-500"
            />
          </div>

          <div className="rounded-xl border border-slate-700/50 bg-slate-800/60 p-5">
            <label className="mb-3 block text-sm font-semibold text-white">
              Target CVEs
            </label>
            {Object.keys(CVE_DATA).map((cve) => (
              <label
                key={cve}
                className="flex items-center gap-2 py-1 text-sm text-slate-300"
              >
                <input
                  type="checkbox"
                  checked={form.cves[cve]}
                  onChange={(e) =>
                    update("cves", { ...form.cves, [cve]: e.target.checked })
                  }
                  className="rounded border-slate-600 bg-slate-700 text-blue-500 focus:ring-blue-500"
                />
                <span className="font-mono text-xs">{cve}</span>
              </label>
            ))}
          </div>
        </div>

        {/* Submit */}
        <button
          type="submit"
          disabled={loading}
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-blue-600 px-6 py-3 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:opacity-50"
        >
          {loading ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Play className="h-4 w-4" />
          )}
          Launch Assessment
        </button>

        {error && (
          <p className="text-center text-xs text-red-400">
            Could not start the assessment: {error}
          </p>
        )}
      </form>
    </div>
  );
}
