import React from 'react';
import clsx from 'clsx';

const clamp = (v) => Math.min(1, Math.max(0, Number(v) || 0));

/**
 * 0..1 score on a track with labelled threshold ticks.
 * ticks: [{ value, label, tone? }] - the fill takes the tone of the highest tick crossed.
 */
export function ScoreBar({ value, ticks = [], label, valueText }) {
  const score = typeof value === 'number' && Number.isFinite(value) ? clamp(value) : null;
  const crossed = ticks.filter((tick) => score !== null && score >= tick.value).sort((a, b) => b.value - a.value)[0];
  const fill = { bad: 'bg-bad', warn: 'bg-warn' }[crossed?.tone] || 'bg-muted';
  return (
    <div>
      {(label || valueText) && (
        <div className="flex items-baseline justify-between gap-3 mb-1.5">
          {label && <span className="text-xs text-muted">{label}</span>}
          {valueText && <span className="text-sm font-medium text-ink tabular-nums">{valueText}</span>}
        </div>
      )}
      <div
        className="relative h-2 rounded-full bg-raised border border-line"
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={1}
        aria-valuenow={score ?? undefined}
        aria-valuetext={valueText}
      >
        {score !== null && (
          <div className={clsx('absolute inset-y-0 left-0 rounded-full', fill)} style={{ width: `${score * 100}%` }} />
        )}
        {ticks.map((tick) => (
          <span
            key={tick.label}
            className="absolute -top-1 -bottom-1 w-0.5 bg-ink"
            style={{ left: `calc(${clamp(tick.value) * 100}% - 1px)` }}
            aria-hidden
          />
        ))}
      </div>
      {ticks.length > 0 && (
        <div className="relative h-4 mt-1 text-[11px] text-muted tabular-nums" aria-hidden>
          {ticks.map((tick) => (
            <span
              key={tick.label}
              className="absolute -translate-x-1/2 whitespace-nowrap"
              style={{ left: `${clamp(tick.value) * 100}%` }}
            >
              {tick.label} {clamp(tick.value).toFixed(2)}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export default ScoreBar;
