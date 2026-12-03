import React, { useEffect, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import toast from 'react-hot-toast';
import { changePassword, updateMe } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { NewPasswordFields, PasswordInput, passwordProblems } from '../components/PasswordFields';
import { RoleBadge } from '../components/SeverityBadge';
import { Banner, Button, Card, Field, Input, KeyValue, PageHeader } from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';
import { formatDateTime, initials } from '../lib/format';

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function ProfileForm() {
  const { T } = useTranslation();
  const { user, updateUser } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [email, setEmail] = useState(user?.email || '');
  const [saving, setSaving] = useState(false);
  const emailError = email && !EMAIL_PATTERN.test(email) ? T.field_email_invalid : null;
  const dirty = fullName !== (user?.full_name || '') || email !== (user?.email || '');

  const submit = async (event) => {
    event.preventDefault();
    if (emailError) return;
    setSaving(true);
    try {
      updateUser(await updateMe({ full_name: fullName, email }));
      toast.success(T.profile_saved);
    } catch (err) {
      toast.error(apiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label={T.field_full_name}>
        <Input value={fullName} onChange={(e) => setFullName(e.target.value)} maxLength={150} />
      </Field>
      <Field label={T.field_email} error={emailError}>
        <Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} maxLength={255} />
      </Field>
      <div className="flex justify-end">
        <Button type="submit" variant="primary" loading={saving} disabled={!dirty || Boolean(emailError)}>{T.save}</Button>
      </div>
    </form>
  );
}

function PasswordForm() {
  const { T } = useTranslation();
  const { user, signIn } = useAuth();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const submit = async (event) => {
    event.preventDefault();
    setSubmitted(true);
    setError('');
    if (!current || passwordProblems(next, user?.username).length || next !== confirm) return;
    setSaving(true);
    try {
      const result = await changePassword({ current_password: current, new_password: next });
      signIn(result.access_token, result.user);
      toast.success(T.password_changed);
      setCurrent('');
      setNext('');
      setConfirm('');
      setSubmitted(false);
    } catch (err) {
      setError(apiErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4" noValidate>
      <p className="text-sm text-muted">{T.password_hint}</p>
      {error && <Banner tone="bad" title={error} className="mb-0" />}
      <Field label={T.password_current} required error={submitted && !current ? T.field_required : null}>
        <PasswordInput value={current} onChange={setCurrent} autoComplete="current-password" />
      </Field>
      <NewPasswordFields
        value={next}
        confirm={confirm}
        onChange={setNext}
        onConfirmChange={setConfirm}
        username={user?.username}
        showErrors={submitted}
        newLabel={T.password_new}
      />
      <div className="flex justify-end pt-4 border-t border-line">
        <Button type="submit" variant="primary" loading={saving}>{T.password_title}</Button>
      </div>
    </form>
  );
}

export function Profile() {
  const { T } = useTranslation();
  const { user } = useAuth();
  const location = useLocation();
  const passwordRef = useRef(null);

  useEffect(() => {
    if (location.hash === '#password' && passwordRef.current) {
      passwordRef.current.scrollIntoView({ block: 'start' });
      passwordRef.current.querySelector('input')?.focus();
    }
  }, [location.hash]);

  return (
    <>
      <PageHeader
        title={T.profile_title}
        subtitle={T.profile_subtitle}
        meta={user && (
          <>
            <span className="inline-flex items-center gap-2">
              <span className="w-6 h-6 rounded-full bg-accent-soft text-accent-ink flex items-center justify-center text-[11px] font-semibold" aria-hidden>
                {initials(user.full_name || user.username)}
              </span>
              <span className="text-ink font-medium">{user.full_name || user.username}</span>
            </span>
            <RoleBadge role={user.role} />
          </>
        )}
      />
      {user?.must_change_password && <Banner tone="warn">{T.must_change_banner}</Banner>}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="space-y-4">
          <Card title={T.profile_details}>
            <KeyValue
              items={[
                [T.field_username, <span className="mono">{user?.username}</span>],
                [T.field_role, <RoleBadge role={user?.role} />],
                [T.profile_created, formatDateTime(user?.created_at)],
                [T.profile_last_login, user?.last_login ? formatDateTime(user.last_login) : T.never],
                [T.profile_password_changed, user?.password_changed_at ? formatDateTime(user.password_changed_at) : T.never],
              ]}
            />
            <p className="help mt-3">{T[`role_${user?.role}_desc`]}</p>
          </Card>
          <Card title={T.profile_edit}>
            <ProfileForm />
          </Card>
        </div>
        <div ref={passwordRef} id="password">
          <Card title={T.password_title}>
            <PasswordForm />
          </Card>
        </div>
      </div>
    </>
  );
}

export default Profile;
