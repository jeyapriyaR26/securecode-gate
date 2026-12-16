
const stats = [
  { label: "Total Scans", value: "0", note: "No scans performed yet", icon: "⌕" },
  { label: "Security Issues", value: "—", note: "Awaiting first scan", icon: "⚠" },
  { label: "Policies Active", value: "0", note: "No policies configured", icon: "◈" },
  { label: "Repositories", value: "0", note: "No repositories connected", icon: "⌘" },
];

const activities = [
  { name: "No scan activity yet", detail: "Your scan history will appear here.", status: "Waiting", color: "text-zinc-400" },
];

export default function Home() {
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
              <span className="rounded-full border border-emerald-400/20 bg-emerald-400/10 px-3 py-1.5 text-xs text-emerald-300">
                ● System ready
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
                {stats.map((stat) => (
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
                <p className="mt-3 text-sm leading-6 text-slate-400">
                  Prepare to inspect source code for potential security
                  vulnerabilities and unsafe coding patterns.
                </p>
                <p className="mt-5 text-xs text-amber-300">
                  Coming soon · Scanner not implemented yet
                </p>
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
                <span className="text-xs text-slate-500">Scan history</span>
              </div>

              {activities.map((activity) => (
                <div key={activity.name} className="flex flex-wrap items-center justify-between gap-3 border-t border-white/10 py-4">
                  <div>
                    <p className="text-sm font-medium">{activity.name}</p>
                    <p className="mt-1 text-xs text-slate-500">{activity.detail}</p>
                  </div>
                  <span className={`text-xs ${activity.color}`}>{activity.status}</span>
                </div>
              ))}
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
