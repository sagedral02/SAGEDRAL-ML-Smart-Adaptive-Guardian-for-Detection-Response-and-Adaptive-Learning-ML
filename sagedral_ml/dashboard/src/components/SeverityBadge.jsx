import React from 'react';
import clsx from 'clsx';
import { ChevronDown, ChevronUp, ChevronsUp, Minus } from 'lucide-react';
import { Badge } from './ui';
import { useTranslation } from '../i18n/hook';

// Severity hues are identical in both themes; the glyph colour is picked per
// hue for contrast (dark glyph on the light orange/amber discs).
const SEVERITY = {
  CRITICAL: { bg: 'bg-sev-critical', fg: 'text-white', Icon: ChevronsUp },
  HIGH: { bg: 'bg-sev-high', fg: 'text-black/80', Icon: ChevronUp },
  MEDIUM: { bg: 'bg-sev-medium', fg: 'text-black/80', Icon: Minus },
  LOW: { bg: 'bg-sev-low', fg: 'text-white', Icon: ChevronDown },
};

/** Round coloured icon followed by the severity name (colour is never the only cue). */
export function SeverityBadge({ severity, className }) {
  const { T } = useTranslation();
  const key = String(severity || 'LOW').toUpperCase();
  const known = Boolean(SEVERITY[key]);
  const { bg, fg, Icon } = SEVERITY[key] || SEVERITY.LOW;
  return (
    <span className={clsx('inline-flex items-center gap-2 text-sm text-ink whitespace-nowrap', className)}>
      <span className={clsx('w-4 h-4 rounded-full flex items-center justify-center shrink-0', bg, fg)} aria-hidden>
        <Icon className="w-3 h-3" strokeWidth={3} />
      </span>
      {T[`severity_${key}`] || (known ? key : severity || key)}
    </span>
  );
}

export function ActionBadge({ action }) {
  const { T } = useTranslation();
  const blocked = action === 'BLOCKED';
  return <Badge tone={blocked ? 'bad' : 'neutral'}>{T[`action_${action}`] || action}</Badge>;
}

export function RoleBadge({ role }) {
  const { T } = useTranslation();
  const tone = role === 'admin' ? 'accent' : 'neutral';
  return <Badge tone={tone}>{T[`role_${role}`] || role}</Badge>;
}

export default SeverityBadge;
