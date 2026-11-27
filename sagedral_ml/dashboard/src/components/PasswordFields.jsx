import React, { useState } from 'react';
import clsx from 'clsx';
import { Eye, EyeOff } from 'lucide-react';
import { Field, Input } from './ui';
import { useTranslation } from '../i18n/hook';

export const PASSWORD_MIN = 12;

/** Mirrors the server policy so most problems are caught before submit. */
export function passwordProblems(password, username = '') {
  const value = password || '';
  const problems = [];
  if (value.length < PASSWORD_MIN) problems.push('length');
  if (!/[A-Za-z]/.test(value) || !/\d/.test(value)) problems.push('mix');
  if (username && value.toLowerCase().includes(username.toLowerCase())) problems.push('username');
  return problems;
}

export function passwordStrength(password) {
  const value = password || '';
  let score = 0;
  if (value.length >= PASSWORD_MIN) score += 1;
  if (value.length >= 16) score += 1;
  if (/[a-z]/.test(value) && /[A-Z]/.test(value)) score += 1;
  if (/\d/.test(value) && /[^A-Za-z0-9]/.test(value)) score += 1;
  return Math.min(score, 4);
}

function StrengthMeter({ password }) {
  const { t, T } = useTranslation();
  const score = passwordStrength(password);
  const colors = ['bg-bad', 'bg-bad', 'bg-warn', 'bg-ok', 'bg-ok'];
  return (
    <div className="mt-2" aria-live="polite">
      <div className="flex gap-1">
        {[0, 1, 2, 3].map((index) => (
          <span key={index} className={clsx('h-1 flex-1 rounded-full', index < score ? colors[score] : 'bg-line')} />
        ))}
      </div>
      <p className="help">{t('password_strength', { level: T[`strength_${score}`] })}</p>
    </div>
  );
}

export function PasswordInput({ value, onChange, autoComplete = 'new-password', ...props }) {
  const { T } = useTranslation();
  const [visible, setVisible] = useState(false);
  return (
    <div className="relative">
      <Input
        type={visible ? 'text' : 'password'}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        autoComplete={autoComplete}
        className="pr-10"
        {...props}
      />
      <button
        type="button"
        onClick={() => setVisible((v) => !v)}
        className="absolute right-1 top-1/2 -translate-y-1/2 h-7 w-8 flex items-center justify-center rounded text-muted hover:text-ink"
        aria-label={visible ? T.login_hide_password : T.login_show_password}
      >
        {visible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
      </button>
    </div>
  );
}

/** New password + confirmation with live policy feedback. */
export function NewPasswordFields({ value, confirm, onChange, onConfirmChange, username, showErrors, newLabel }) {
  const { T } = useTranslation();
  const problems = passwordProblems(value, username);
  const mismatch = confirm.length > 0 && confirm !== value;
  return (
    <>
      <Field
        label={newLabel || T.field_password}
        required
        error={showErrors && problems.length ? T.err_password_policy : null}
        help={T.err_password_policy}
      >
        <PasswordInput value={value} onChange={onChange} />
      </Field>
      {value && <StrengthMeter password={value} />}
      <Field
        label={T.field_password_confirm}
        required
        className="mt-4"
        error={(showErrors || mismatch) && confirm !== value ? T.field_password_mismatch : null}
      >
        <PasswordInput value={confirm} onChange={onConfirmChange} />
      </Field>
    </>
  );
}
