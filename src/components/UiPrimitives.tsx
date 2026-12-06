import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

export function SeverityIndicator({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  if (s === 'critical') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-600 dark:text-red-400 whitespace-nowrap">
        <AlertOctagon className="w-3.5 h-3.5 shrink-0" />
        <span>Critical</span>
      </span>
    );
  }
  if (s === 'high') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-orange-600 dark:text-orange-400 whitespace-nowrap">
        <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
        <span>High</span>
      </span>
    );
  }
  if (s === 'medium') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        <span>Medium</span>
      </span>
    );
  }
  if (s === 'low') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        <span>Low</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 whitespace-nowrap">
      <Info className="w-3.5 h-3.5 shrink-0" />
      <span>Info</span>
    </span>
  );
}

export function DataClassificationBanner({ label }: { label: string }) {
  const isDemo = label.toUpperCase().includes('DEMO');
  return (
    <div
      className={`px-4 py-2.5 rounded-lg border text-xs flex flex-wrap items-center justify-between gap-2 ${
        isDemo
          ? 'bg-amber-50/70 border-amber-200 text-amber-900 dark:bg-amber-950/30 dark:border-amber-800/60 dark:text-amber-200'
          : 'bg-emerald-50/70 border-emerald-200 text-emerald-900 dark:bg-emerald-950/30 dark:border-emerald-800/60 dark:text-emerald-200'
      }`}
    >
      <div className="flex items-center gap-2 font-medium">
        <Info className="w-4 h-4 shrink-0" />
        <span>Telemetry Source Mode: {label}</span>
      </div>
      <span className="text-slate-600 dark:text-slate-400">
        Simulated baselines remain labeled DEMO DATA until live SIEM credentials are verified in SIEM Integrations.
      </span>
    </div>
  );
}

export function SectionHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-50">{title}</h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 mt-0.5">{subtitle}</p>
      </div>
      {action && <div className="flex items-center gap-2 shrink-0">{action}</div>}
    </div>
  );
}

export function Panel({
  title,
  subtitle,
  headerRight,
  children,
  className = '',
}: {
  title?: string;
  subtitle?: string;
  headerRight?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section
      className={`bg-white dark:bg-[#0D1627] border border-slate-200 dark:border-slate-800/90 rounded-xl p-5 ${className}`}
    >
      {(title || headerRight) && (
        <div className="flex items-start justify-between gap-4 mb-4">
          <div>
            {title && <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</h2>}
            {subtitle && <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{subtitle}</p>}
          </div>
          {headerRight && <div className="shrink-0">{headerRight}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function LoadingRows({ count = 4 }: { count?: number }) {
  return (
    <div className="space-y-2.5 animate-pulse">
      {Array.from({ length: count }).map((_, i) => (
        <div key={i} className="h-10 rounded-lg bg-slate-100 dark:bg-slate-800/60" />
      ))}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="py-10 px-6 text-center border border-dashed border-slate-200 dark:border-slate-800 rounded-lg">
      <p className="text-sm font-medium text-slate-800 dark:text-slate-200">{title}</p>
      <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-md mx-auto">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function formatIsoShort(iso?: string | null): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}
