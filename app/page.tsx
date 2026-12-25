"use client";

import { useEffect, useState } from "react";

type CheckStatus = "pass" | "warn" | "fail";

interface CheckResult {
  id: string;
  title: string;
  group: string;
  status: CheckStatus;
  detail: string;
  fix: string;
  points: number;
  maxPoints: number;
}

interface ScanResult {
  inputUrl: string;
  finalUrl: string;
  statusCode: number;
  responseTimeMs: number;
  score: number;
  grade: string;
  checks: CheckResult[];
  headers: Record<string, string>;
  scannedAt: string;
}

interface HistoryEntry {
  url: string;
  finalUrl: string;
  score: number;
  grade: string;
  scannedAt: string;
}

const HISTORY_KEY = "websec-checker-history";
const EXAMPLES = [
  { label: "github.com", url: "https://github.com" },
  { label: "example.com", url: "https://example.com" },
  { label: "neverssl.com (no HTTPS)", url: "http://neverssl.com" },
];

const STATUS_STYLES: Record<CheckStatus, { badge: string; icon: string; label: string }> = {
  pass: { badge: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40", icon: "✓", label: "Pass" },
  warn: { badge: "bg-amber-500/15 text-amber-300 border-amber-500/40", icon: "!", label: "Warning" },
  fail: { badge: "bg-red-500/15 text-red-300 border-red-500/40", icon: "✗", label: "Fail" },
};

function scoreColor(score: number): string {
  if (score >= 75) return "#34d399";
  if (score >= 60) return "#fbbf24";
  if (score >= 40) return "#fb923c";
  return "#f87171";
}

function ScoreRing({ score, grade }: { score: number; grade: string }) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const filled = (score / 100) * circumference;
  return (
    <div className="relative h-32 w-32 shrink-0" role="img" aria-label={`Security score ${score} out of 100, grade ${grade}`}>
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={radius} fill="none" stroke="#24365a" strokeWidth="10" />
        <circle
          cx="60"
          cy="60"
          r={radius}
          fill="none"
          stroke={scoreColor(score)}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={`${filled} ${circumference}`}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold">{score}</span>
        <span className="text-xs text-slate-400">/ 100 · Grade {grade}</span>
      </div>
    </div>
  );
}

export default function Home() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    try {
      const raw = localStorage.getItem(HISTORY_KEY);
      if (raw) setHistory(JSON.parse(raw) as HistoryEntry[]);
    } catch {
      /* corrupted history is not fatal */
    }
  }, []);

  async function runScan(target: string) {
    const trimmed = target.trim();
    if (!trimmed || loading) return;
    setLoading(true);
    setError(null);
    setCopied(false);
    try {
      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: trimmed }),
      });
      const data = (await res.json()) as ScanResult & { error?: string };
      if (!res.ok) {
        setError(data.error ?? "The scan failed. Please try again.");
        setResult(null);
        return;
      }
      setResult(data);
      setHistory((prev) => {
        const entry: HistoryEntry = {
          url: data.inputUrl,
          finalUrl: data.finalUrl,
          score: data.score,
          grade: data.grade,
          scannedAt: data.scannedAt,
        };
        const next = [entry, ...prev.filter((h) => h.finalUrl !== entry.finalUrl)].slice(0, 10);
        try {
          localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
        } catch {
          /* storage full/blocked */
        }
        return next;
      });
    } catch {
      setError("Could not reach the scanner. Check your connection and try again.");
      setResult(null);
    } finally {
      setLoading(false);
    }
  }

  async function copyReport() {
    if (!result) return;
    const lines = [
      `WebSec Checker report`,
      `Site: ${result.finalUrl}`,
      `Score: ${result.score}/100 (Grade ${result.grade})`,
      `Status: HTTP ${result.statusCode} · Response time: ${result.responseTimeMs} ms`,
      `Scanned: ${new Date(result.scannedAt).toLocaleString()}`,
      "",
      ...result.checks.map(
        (c) => `[${STATUS_STYLES[c.status].label.toUpperCase()}] ${c.title} (${c.points}/${c.maxPoints}) — ${c.detail}`,
      ),
      "",
      "Educational header check only — not a full security audit.",
    ];
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  function clearHistory() {
    setHistory([]);
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      /* ignore */
    }
  }

  const groups = result
    ? [...new Set(result.checks.map((c) => c.group))]
    : [];

  return (
    <main className="mx-auto w-[min(920px,94%)] pb-16">
      <header className="pt-12 pb-6 text-center">
        <p className="inline-block rounded-full border border-sky-500/40 bg-sky-500/10 px-3 py-1 text-sm text-sky-300">
          🛡️ Cybersecurity awareness tool
        </p>
        <h1 className="mt-4 text-4xl font-bold tracking-tight sm:text-5xl">WebSec Checker</h1>
        <p className="mx-auto mt-3 max-w-2xl text-slate-300">
          Enter a website URL and get a 0–100 security score. We check HTTPS, HSTS, CSP and
          other security headers on the server, then explain every finding in plain language
          with the fix.
        </p>
      </header>

      <section aria-label="Scan a website" className="rounded-2xl border border-slate-700/60 bg-slate-900/70 p-5 sm:p-6">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            runScan(url);
          }}
        >
          <label htmlFor="scan-url" className="mb-2 block font-medium">
            Website URL
          </label>
          <div className="flex flex-col gap-3 sm:flex-row">
            <input
              id="scan-url"
              type="text"
              inputMode="url"
              autoComplete="off"
              spellCheck={false}
              placeholder="https://example.com"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="w-full rounded-xl border border-slate-600 bg-slate-950 px-4 py-3 text-base outline-none placeholder:text-slate-500 focus:border-sky-400 focus:ring-2 focus:ring-sky-500/40"
            />
            <button
              type="submit"
              disabled={loading || url.trim() === ""}
              className="shrink-0 rounded-xl bg-sky-500 px-6 py-3 font-semibold text-slate-950 transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading ? "Scanning…" : "Scan website"}
            </button>
          </div>
        </form>

        <div className="mt-4 flex flex-wrap items-center gap-2 text-sm">
          <span className="text-slate-400">Try:</span>
          {EXAMPLES.map((ex) => (
            <button
              key={ex.url}
              type="button"
              disabled={loading}
              onClick={() => {
                setUrl(ex.url);
                runScan(ex.url);
              }}
              className="rounded-full border border-slate-600 px-3 py-1 text-slate-200 transition hover:border-sky-400 hover:text-sky-300 disabled:opacity-50"
            >
              {ex.label}
            </button>
          ))}
        </div>

        <div aria-live="polite">
          {loading && (
            <p className="mt-5 text-sky-300">Contacting the site and checking its headers…</p>
          )}
          {error && (
            <p role="alert" className="mt-5 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-red-200">
              {error}
            </p>
          )}
        </div>
      </section>

      {result && !loading && (
        <section aria-label="Scan results" className="mt-6 rounded-2xl border border-slate-700/60 bg-slate-900/70 p-5 sm:p-6">
          <div className="flex flex-col items-center gap-6 sm:flex-row">
            <ScoreRing score={result.score} grade={result.grade} />
            <div className="min-w-0 flex-1 text-center sm:text-left">
              <h2 className="break-all text-xl font-semibold">{result.finalUrl}</h2>
              {result.finalUrl !== result.inputUrl && (
                <p className="mt-1 break-all text-sm text-slate-400">
                  Redirected from {result.inputUrl}
                </p>
              )}
              <dl className="mt-3 flex flex-wrap justify-center gap-x-6 gap-y-1 text-sm text-slate-300 sm:justify-start">
                <div>
                  <dt className="inline text-slate-500">HTTP status: </dt>
                  <dd className="inline font-medium">{result.statusCode}</dd>
                </div>
                <div>
                  <dt className="inline text-slate-500">Response time: </dt>
                  <dd className="inline font-medium">{result.responseTimeMs} ms</dd>
                </div>
                <div>
                  <dt className="inline text-slate-500">Scanned: </dt>
                  <dd className="inline font-medium">
                    {new Date(result.scannedAt).toLocaleString()}
                  </dd>
                </div>
              </dl>
              <button
                type="button"
                onClick={copyReport}
                className="mt-4 rounded-xl border border-slate-600 px-4 py-2 text-sm font-medium transition hover:border-sky-400 hover:text-sky-300"
              >
                {copied ? "Report copied ✓" : "Copy report"}
              </button>
            </div>
          </div>

          {groups.map((group) => (
            <div key={group} className="mt-8">
              <h3 className="text-sm font-semibold tracking-wide text-slate-400 uppercase">{group}</h3>
              <ul className="mt-3 space-y-3">
                {result.checks
                  .filter((c) => c.group === group)
                  .map((c) => (
                    <li key={c.id} className="rounded-xl border border-slate-700/60 bg-slate-950/60 p-4">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${STATUS_STYLES[c.status].badge}`}
                        >
                          <span aria-hidden="true">{STATUS_STYLES[c.status].icon}</span>
                          {STATUS_STYLES[c.status].label}
                        </span>
                        <span className="font-medium">{c.title}</span>
                        <span className="ml-auto text-sm text-slate-400">
                          {c.points}/{c.maxPoints} pts
                        </span>
                      </div>
                      <p className="mt-2 text-sm text-slate-300">{c.detail}</p>
                      <p className="mt-1 text-sm text-slate-400">
                        <span className="font-medium text-slate-300">Fix: </span>
                        {c.fix}
                      </p>
                    </li>
                  ))}
              </ul>
            </div>
          ))}

          {Object.keys(result.headers).length > 0 && (
            <details className="mt-8">
              <summary className="cursor-pointer text-sm font-medium text-sky-300">
                Response headers we saw
              </summary>
              <div className="mt-3 overflow-x-auto rounded-xl border border-slate-700/60 bg-slate-950/60 p-4">
                <table className="w-full text-left text-sm">
                  <tbody>
                    {Object.entries(result.headers).map(([name, value]) => (
                      <tr key={name} className="border-b border-slate-800 last:border-0">
                        <th scope="row" className="py-2 pr-4 align-top font-mono font-normal whitespace-nowrap text-slate-400">
                          {name}
                        </th>
                        <td className="py-2 font-mono break-all text-slate-200">{value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          )}
        </section>
      )}

      {history.length > 0 && (
        <section aria-label="Recent scans" className="mt-6 rounded-2xl border border-slate-700/60 bg-slate-900/70 p-5 sm:p-6">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-semibold">Recent scans</h2>
            <button
              type="button"
              onClick={clearHistory}
              className="text-sm text-slate-400 transition hover:text-red-300"
            >
              Clear history
            </button>
          </div>
          <ul className="mt-3 divide-y divide-slate-800">
            {history.map((h) => (
              <li key={`${h.finalUrl}-${h.scannedAt}`}>
                <button
                  type="button"
                  disabled={loading}
                  onClick={() => {
                    setUrl(h.url);
                    runScan(h.url);
                  }}
                  className="flex w-full items-center gap-3 py-3 text-left transition hover:text-sky-300 disabled:opacity-50"
                >
                  <span
                    className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full border text-sm font-bold"
                    style={{ color: scoreColor(h.score), borderColor: scoreColor(h.score) }}
                    aria-label={`Score ${h.score}, grade ${h.grade}`}
                  >
                    {h.grade}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium">{h.finalUrl}</span>
                    <span className="block text-xs text-slate-500">
                      {h.score}/100 · {new Date(h.scannedAt).toLocaleString()}
                    </span>
                  </span>
                  <span aria-hidden="true" className="text-slate-500">↻</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      <footer className="mt-10 text-center text-sm text-slate-500">
        <p>
          Educational tool: it only reads a site&apos;s response headers and configuration — it
          does not exploit vulnerabilities or test logins. Only scan websites you own or have
          permission to test. A high score does not guarantee a site is secure.
        </p>
        <p className="mt-2">
          Built by{" "}
          <a
            href="https://github.com/ZeeshanGul404"
            target="_blank"
            rel="noreferrer"
            className="text-sky-400 hover:underline"
          >
            Zeeshan Gul
          </a>{" "}
          · Frontend Developer exploring cybersecurity &amp; AI · Pakistan
        </p>
      </footer>
    </main>
  );
}
