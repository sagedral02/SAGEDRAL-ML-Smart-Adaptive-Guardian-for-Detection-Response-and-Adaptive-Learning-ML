import React from 'react';
import { Link } from 'react-router-dom';
import clsx from 'clsx';

const TONES = { ok: 'text-ok', warn: 'text-warn', bad: 'text-bad' };

/**
 * Dense KPI tile for the SOC overview: label, one value, and a footer line
 * (hint text or a status badge). Renders as a link when `to` is given.
 */
export function KpiTile({ label, value, footer, tone, to, mono, title }) {
  const body = (
    <>
      <p className="text-xs font-medium text-muted truncate">{label}</p>
      <p
        className={clsx(
          'leading-none font-semibold truncate',
          mono ? 'font-mono text-lg tracking-tight' : 'text-[28px] tracking-tight',
          TONES[tone] || 'text-ink'
        )}
        title={title}
      >
        {value}
      </p>
      <div className="mt-auto flex items-center gap-2 min-h-[24px] text-xs text-muted min-w-0">{footer}</div>
    </>
  );
  const className = 'card px-4 py-3 flex flex-col gap-2.5 min-h-[112px] min-w-0';
  if (!to) return <div className={className}>{body}</div>;
  return (
    <Link to={to} className={clsx(className, 'transition-colors hover:border-accent/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/40')}>
      {body}
    </Link>
  );
}

export default KpiTile;
