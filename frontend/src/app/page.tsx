"use client";

import { useEffect, useState } from "react";



type Finding = {
  rule_id: string;
  name: string;
  severity: string;
  line: number;
  description: string;
  recommendation: string;
};
type ScanHistory = {
  id: number;
  language: string;
  total_findings: number;
  severity_summary: {
    HIGH: number;
    MEDIUM: number;
    LOW: number;
  };
  findings: Finding[];
  created_at: string;
};
const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"
).replace(/\/$/, "");

export default function Home() {
  const [sourceCode, setSourceCode] = useState("");
  const [selectedFileName, setSelectedFileName] = useState("");
  const handleFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
  const file = event.target.files?.[0];

  if (!file) return;

  if (!file.name.endsWith(".py")) {
    alert("Please upload a Python (.py) file.");
    event.target.value = "";
    return;
  }

  if (file.size > 100000) {
    alert("File size must be less than 100 KB.");
    event.target.value = "";
    return;
  }

  const reader = new FileReader();

  reader.onload = () => {
    setSourceCode(reader.result as string);
    setSelectedFileName(file.name);
  };

  reader.onerror = () => {
    alert("Unable to read the selected file.");
  };

  reader.readAsText(file);
};
const [findings, setFindings] = useState<Finding[]>([]);
const [scanHistory, setScanHistory] = useState<ScanHistory[]>([]);
const [showAllHistory, setShowAllHistory] = useState(false);
const [scanStatus, setScanStatus] = useState("idle");
const [totalScans, setTotalScans] = useState(0);
const [activities, setActivities] = useState<
  { name: string; detail: string; status: string; color: string }[]
>([]);

const dashboardStats = [
  {
    label: "Total Scans",
    value: scanHistory.length.toString(),
    note: "Total saved scans",
    icon: "⌕",
  },
  {
    label: "Security Issues",
    value: scanHistory
      .reduce((sum, scan) => sum + scan.total_findings, 0)
      .toString(),
    note: "Findings across all scans",
    icon: "⚠",
  },
  {
    label: "High Risk",
    value: scanHistory
      .reduce((sum, scan) => sum + scan.severity_summary.HIGH, 0)
      .toString(),
    note: "High severity findings",
    icon: "🔴",
  },
  {
    label: "Medium Risk",
    value: scanHistory
      .reduce((sum, scan) => sum + scan.severity_summary.MEDIUM, 0)
      .toString(),
    note: "Medium severity findings",
    icon: "🟠",
  },
  {
    label: "Low Risk",
    value: scanHistory
      .reduce((sum, scan) => sum + scan.severity_summary.LOW, 0)
      .toString(),
    note: "Low severity findings",
    icon: "🟢",
  },
  {
    label: "Policies Active",
    value: "0",
    note: "No policies configured",
    icon: "◈",
  },
  {
    label: "Repositories",
    value: "0",
    note: "No repositories connected",
    icon: "⌘",
  },
];


const handleScan = async () => {
  if (!sourceCode.trim()) {
    return;
  }

  setScanStatus("scanning");
  setFindings([]);

  try {
    const response = await fetch(`${API_BASE_URL}/scan`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        source_code: sourceCode,
      }),
    });

    if (!response.ok) {
      throw new Error("Scan request failed");
    }

    const data = await response.json();

    setFindings(data.findings);

    // Refresh saved scan history from the database
    try {
      const historyResponse = await fetch(
        `${API_BASE_URL}/history`
      );

      if (!historyResponse.ok) {
        throw new Error("Failed to refresh scan history");
      }

      const historyData: ScanHistory[] =
        await historyResponse.json();

      setScanHistory(historyData);
    } catch (historyError) {
      console.error("History refresh error:", historyError);
    }

    setTotalScans((previous) => previous + 1);

    setActivities((previous) => [
      {
        name: `Scan completed`,
        detail: `${selectedFileName || "Pasted Python code"} · ${data.findings.length} findings · ${new Date().toLocaleString()}`,
        status: "Completed",
        color: "text-emerald-400",
      },
      ...previous,
    ]);

    setScanStatus("completed");
  } catch (error) {
    console.error(error);
    setScanStatus("error");
  }
};

const downloadReport = () => {
  const severitySummary = {
    HIGH: findings.filter((f) => f.severity === "HIGH").length,
    MEDIUM: findings.filter((f) => f.severity === "MEDIUM").length,
    LOW: findings.filter((f) => f.severity === "LOW").length,
  };

  const report = {
    project: "SecureCode Gate",
    scanned_file: selectedFileName || "Pasted Python code",
    scan_date: new Date().toISOString(),
    language: "Python",
    total_findings: findings.length,
    severity_summary: severitySummary,
    findings: findings,
  };

  const blob = new Blob(
    [JSON.stringify(report, null, 2)],
    { type: "application/json" }
  );

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = "securecode-gate-scan-report.json";
  link.click();

  URL.revokeObjectURL(url);
};


const [backendStatus, setBackendStatus] = useState("checking");

// Check backend connection
useEffect(() => {
  const checkBackend = async () => {
    try {
      const response = await fetch(`${API_BASE_URL}/health`);

      if (!response.ok) {
        throw new Error("Backend request failed");
      }

      const data = await response.json();

      setBackendStatus(
        data.status === "healthy" ? "online" : "offline"
      );
    } catch {
      setBackendStatus("offline");
    }
  };

  checkBackend();

  const interval = window.setInterval(checkBackend, 10000);

  return () => window.clearInterval(interval);
}, []);

// Fetch saved scan history
useEffect(() => {
  const fetchScanHistory = async () => {
    try {
      const response = await fetch(`${API_BASE_URL}/history`);

      if (!response.ok) {
        throw new Error("Failed to fetch scan history");
      }

      const data: ScanHistory[] = await response.json();
      setScanHistory(data);
    } catch (error) {
      console.error("History fetch error:", error);
    }
  };

  fetchScanHistory();
}, []);


  return (
    <main className="min-h-screen bg-[#080d18] text-slate-100">
      <div className="flex min-h-screen">
        <aside className="hidden w-64 shrink-0 border-r border-white/10 bg-[#0b1220] p-6 md:flex md:flex-col">
          <div className="mb-12">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-400/10 text-xl text-cyan-300">
                ⛨
              </div>
              <div>
                <h1 className="text-lg font-bold tracking-wide">SecureCode Gate</h1>
                <p className="text-xs text-slate-500">Security Intelligence</p>
              </div>
            </div>
          </div>

          <p className="mb-4 text-xs font-semibold uppercase tracking-[0.2em] text-slate-500">
            Workspace
          </p>

          <nav className="space-y-2 text-sm">
            <a href="#" className="flex items-center gap-3 rounded-lg border border-cyan-400/20 bg-cyan-400/10 px-4 py-3 text-cyan-300">
              <span>▦</span> Overview
            </a>
            <a href="#scans" className="flex items-center gap-3 rounded-lg px-4 py-3 text-slate-400 transition hover:bg-white/5 hover:text-white">
              <span>⌕</span> Code Scanning
            </a>
            <a href="#policies" className="flex items-center gap-3 rounded-lg px-4 py-3 text-slate-400 transition hover:bg-white/5 hover:text-white">
              <span>◈</span> Security Policies
            </a>
            <a href="#activity" className="flex items-center gap-3 rounded-lg px-4 py-3 text-slate-400 transition hover:bg-white/5 hover:text-white">
              <span>◷</span> Scan History
            </a>
          </nav>

          <div className="mt-auto rounded-xl border border-white/10 bg-white/[0.03] p-4">
            <p className="text-sm font-semibold text-slate-200">Security first.</p>
            <p className="mt-2 text-xs leading-5 text-slate-500">
              Inspect code, identify risks, and strengthen your development workflow.
            </p>
            <div className="mt-4 flex items-center gap-2 text-xs text-emerald-400">
              <span className="h-2 w-2 rounded-full bg-emerald-400" />
              Dashboard available
            </div>
          </div>
        </aside>

        <section className="min-w-0 flex-1">
          <header className="flex flex-wrap items-center justify-between gap-4 border-b border-white/10 px-6 py-5 md:px-10">
            <div>
              <p className="text-xs text-slate-500">WORKSPACE / OVERVIEW</p>
              <h2 className="mt-1 text-xl font-semibold">Security Dashboard</h2>
            </div>
            <div className="flex items-center gap-3">
              <span
  className={`rounded-full border px-3 py-1.5 text-xs ${
    backendStatus === "online"
      ? "border-emerald-400/20 bg-emerald-400/10 text-emerald-300"
      : backendStatus === "offline"
      ? "border-red-400/20 bg-red-400/10 text-red-300"
      : "border-amber-400/20 bg-amber-400/10 text-amber-300"
  }`}
>
  {backendStatus === "online"
    ? "● Backend online"
    : backendStatus === "offline"
    ? "● Backend offline"
    : "● Checking backend"}
              </span>
              <div className="flex h-9 w-9 items-center justify-center rounded-full bg-slate-700 text-sm font-semibold">
                SC
              </div>
            </div>
          </header>

          <div className="mx-auto max-w-7xl space-y-8 px-6 py-9 md:px-10">
            <section className="relative overflow-hidden rounded-2xl border border-cyan-400/20 bg-gradient-to-br from-[#10283c] via-[#102033] to-[#111827] p-7 md:p-10">
              <div className="relative z-10 max-w-2xl">
                <p className="text-xs font-semibold uppercase tracking-[0.25em] text-cyan-300">
                  Application Security Platform
                </p>
                <h3 className="mt-4 text-3xl font-bold leading-tight md:text-4xl">
                  Secure your code.
                  <br />
                  <span className="text-cyan-300">Control your risks.</span>
                </h3>
                <p className="mt-4 max-w-xl text-sm leading-7 text-slate-300">
                  Analyze source code, identify security weaknesses, and
                  enforce security policies throughout your development lifecycle.
                </p>
                <a href="#scans" className="mt-7 inline-flex items-center gap-2 rounded-lg bg-cyan-400 px-5 py-3 text-sm font-bold text-slate-950 transition hover:bg-cyan-300">
                  Explore code scanning <span>→</span>
                </a>
              </div>
              <div className="pointer-events-none absolute -right-10 -top-20 h-72 w-72 rounded-full border border-cyan-300/10" />
              <div className="pointer-events-none absolute -right-2 -top-12 h-56 w-56 rounded-full border border-cyan-300/10" />
              <div className="pointer-events-none absolute -bottom-28 right-24 h-64 w-64 rounded-full border border-cyan-300/10" />
            </section>

            <section>
              <div className="mb-5 flex items-center justify-between">
                <div>
                  <h3 className="text-lg font-semibold">Security Overview</h3>
                  <p className="mt-1 text-sm text-slate-500">Your workspace at a glance</p>
                </div>
                <span className="text-xs text-slate-500">Live data will appear here</span>
              </div>

              <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
                {dashboardStats.map((stat) => (
                  <div key={stat.label} className="rounded-xl border border-white/10 bg-[#101827] p-5">
                    <div className="flex items-center justify-between">
                      <p className="text-sm text-slate-400">{stat.label}</p>
                      <span className="text-xl text-cyan-300">{stat.icon}</span>
                    </div>
                    <p className="mt-5 text-3xl font-bold">{stat.value}</p>
                    <p className="mt-2 text-xs text-slate-500">{stat.note}</p>
                  </div>
                ))}
              </div>
            </section>

            <section id="scans" className="grid gap-5 lg:grid-cols-2">

<div className="rounded-xl border border-white/10 bg-[#101827] p-6">
  <div className="flex items-center justify-between">
    <h3 className="font-semibold">Code Scanning</h3>
    <span className="text-xl text-cyan-300">⌕</span>
  </div>

  <p className="mt-3 text-sm text-slate-400">
    Paste Python source code below to identify potential security weaknesses.
  </p>
  <div className="mt-5">
  <label className="mb-2 block text-sm font-medium text-slate-300">
    Upload Python File (.py)
  </label>

  <input
    type="file"
    accept=".py"
    onChange={handleFileUpload}
    className="block w-full rounded-lg border border-white/10 bg-[#080d18] p-3 text-sm text-slate-300"
  />

  {selectedFileName && (
    <p className="mt-2 text-xs text-emerald-400">
      Selected file: {selectedFileName}
    </p>
  )}
</div>

  <textarea
    value={sourceCode}
    onChange={(e) => setSourceCode(e.target.value)}
    placeholder="Paste your Python code here..."
    className="mt-5 min-h-48 w-full rounded-lg border border-white/10 bg-[#080d18] p-4 font-mono text-sm text-slate-200 outline-none focus:border-cyan-400"
  />

  <button
    onClick={handleScan}
    disabled={!sourceCode.trim() || scanStatus === "scanning"}
    className="mt-4 rounded-lg bg-cyan-400 px-5 py-3 text-sm font-bold text-slate-950 transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-50"
  >
    {scanStatus === "scanning" ? "Scanning..." : "Run Security Scan"}
  </button>

  {scanStatus === "error" && (
    <p className="mt-4 text-sm text-red-400">
      Scan failed. Check whether the backend is running.
    </p>
  )}

  {scanStatus === "completed" && (
    <div className="mt-5">
      <h4 className="font-semibold text-cyan-300">
        Scan Results: {findings.length} findings detected
      </h4>
      <button
  onClick={downloadReport}
  className="mt-3 rounded-lg border border-cyan-400/30 bg-cyan-400/10 px-4 py-2 text-sm font-semibold text-cyan-300 transition hover:bg-cyan-400/20"
>
  Download Scan Report
</button>

      {findings.length === 0 ? (
        <p className="mt-3 text-sm text-emerald-400">
          No configured security patterns detected.
        </p>
      ) : (
        <div className="mt-4 space-y-3">
          {findings.map((finding, index) => (
            <div
              key={`${finding.rule_id}-${finding.line}-${index}`}
              className="rounded-lg border border-white/10 bg-[#080d18] p-4"
            >
              <div className="flex flex-wrap justify-between gap-2">
                <p className="font-semibold text-slate-200">
                  {finding.name}
                </p>
                <span className={
                  finding.severity === "HIGH"
                    ? "text-xs font-bold text-red-400"
                    : "text-xs font-bold text-amber-300"
                }>
                  {finding.severity}
                </span>
              </div>

              <p className="mt-2 text-xs text-slate-500">
                {finding.rule_id} · Line {finding.line}
              </p>

              <p className="mt-3 text-sm text-slate-400">
                {finding.description}
              </p>

              <p className="mt-2 text-sm text-cyan-300">
                Fix: {finding.recommendation}
              </p>
            </div>
          ))}
        </div>
      )}
    </div>
  )}
</div>



              <div id="policies" className="rounded-xl border border-white/10 bg-[#101827] p-6">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold">Security Policies</h3>
                  <span className="text-xl text-cyan-300">◈</span>
                </div>
                <p className="mt-3 text-sm leading-6 text-slate-400">
                  Define security rules and approved configurations to help
                  maintain consistent security standards.
                </p>
                <p className="mt-5 text-xs text-amber-300">
                  Coming soon · Policy engine not implemented yet
                </p>
              </div>
            </section>

            <section id="activity" className="rounded-xl border border-white/10 bg-[#101827] p-6">
              <div className="mb-5 flex items-center justify-between">
                <div>
                  <h3 className="font-semibold">Recent Activity</h3>
                  <p className="mt-1 text-sm text-slate-500">Latest workspace events</p>
                </div>
                <button
                  type="button"
                  onClick={() => setShowAllHistory((current) => !current)}
                  disabled={scanHistory.length <= 5}
                  className="rounded-lg border border-cyan-400/30 px-3 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-400/10 disabled:cursor-default disabled:border-white/10 disabled:text-slate-500 disabled:hover:bg-transparent"
                >
                  {scanHistory.length <= 5
                    ? `All ${scanHistory.length} scans shown`
                    : showAllHistory
                    ? "Show less"
                    : `View all ${scanHistory.length} scans`}
                </button>
              </div>


{scanHistory.length > 0 ? (
  (showAllHistory ? scanHistory : scanHistory.slice(0, 5)).map((scan) => (
    <div
      key={scan.id}
      className="flex flex-wrap items-center justify-between gap-3 border-t border-white/10 py-4"
    >
      <div>
        <p className="text-sm font-medium">
          Scan #{scan.id} completed
        </p>

        <p className="mt-1 text-xs text-slate-500">
          {scan.language.toUpperCase()} · {scan.total_findings} findings ·{" "}
          {new Date(scan.created_at).toLocaleString()}
        </p>

        <p className="mt-1 text-xs text-slate-400">
          High: {scan.severity_summary.HIGH} ·
          Medium: {scan.severity_summary.MEDIUM} ·
          Low: {scan.severity_summary.LOW}
        </p>
      </div>

      <span className="text-xs text-emerald-400">
        Completed
      </span>
    </div>
  ))
) : (
  <p className="border-t border-white/10 py-4 text-sm text-slate-500">
    No saved scans yet. Run your first security scan!
  </p>
)}

            </section>

            <footer className="border-t border-white/10 pt-6 text-center text-xs text-slate-600">
              SecureCode Gate · Application Security &amp; Policy Governance
            </footer>
          </div>
        </section>
      </div>
    </main>
  );
}
