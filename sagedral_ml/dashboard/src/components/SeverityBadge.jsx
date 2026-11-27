import React from 'react';
import clsx from 'clsx';
import { ChevronDown, ChevronUp, ChevronsUp, Minus } from 'lucide-react';
import { Badge } from './ui';
import { useTranslation } from '../i18n/hook';

const SEVERITY = {
  CRITICAL: { bg: 'bg-sev-critical', Icon: ChevronsUp },
  HIGH: { bg: 'bg-sev-high', Icon: ChevronUp },
  MEDIUM: { bg: 'bg-sev-medium', Icon: Minus },
  LOW: { bg: 'bg-sev-low', Icon: ChevronDown },
};

/** Round coloured icon followed by the severity name. */
export function SeverityBadge({ severity }) {
  const { T } = useTranslation();
  const key = String(severity || 'LOW').toUpperCase();
  const { bg, Icon } = SEVERITY[key] || SEVERITY.LOW;
  return (
    <span className="inline-flex items-center gap-2 text-sm text-ink whitespace-nowrap">
      <span className={clsx('w-4 h-4 rounded-full text-white flex items-center justify-center shrink-0', bg)} aria-hidden>
        <Icon className="w-3 h-3" strokeWidth={3} />
      </span>
      {T[`severity_${key}`] || key}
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
