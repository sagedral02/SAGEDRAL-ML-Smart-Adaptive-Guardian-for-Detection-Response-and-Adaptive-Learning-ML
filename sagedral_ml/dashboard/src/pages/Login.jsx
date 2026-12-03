import React, { useState } from 'react';
import { Activity, Ban, BrainCircuit } from 'lucide-react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { login } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { LogoMark } from '../components/Logo';
import { PasswordInput } from '../components/PasswordFields';
import { Banner, Button, Field, Input } from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';

export function Login() {
  const { T } = useTranslation();
  const { token, signIn, endedReason } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const from = location.state?.from?.pathname || '/';
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(endedReason === 'expired' ? T.err_session : '');

  if (token) return <Navigate to={from} replace />;

  const submit = async (event) => {
    event.preventDefault();
    if (!username || !password) return;
    setLoading(true);
    setError('');
    try {
      const result = await login(username.trim(), password);
      signIn(result.access_token, result.user);
      navigate(result.user?.must_change_password ? '/profile#password' : from, { replace: true });
    } catch (err) {
      setError(apiErrorMessage(err, 'err_invalid_credentials'));
      setPassword('');
    } finally {
      setLoading(false);
    }
  };

  const capabilities = [
    [Activity, T.login_cap_detect],
    [Ban, T.login_cap_respond],
    [BrainCircuit, T.login_cap_learn],
  ];

  return (
    <div className="min-h-screen grid lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)] bg-canvas">
      <aside className="hidden lg:flex flex-col justify-between bg-chrome text-chrome-ink border-r border-chrome-line px-10 py-10">
        <div className="flex items-center gap-3 text-white">
          <LogoMark className="w-8 h-8" />
          <div>
            <p className="text-base font-semibold tracking-tight leading-none">{T.app_brand}</p>
            <p className="text-xs text-chrome-ink mt-1">{T.app_product}</p>
          </div>
        </div>
        <div className="max-w-sm">
          <p className="text-2xl font-semibold tracking-tight text-white leading-snug">{T.login_subtitle}</p>
          <ul className="mt-8 space-y-4">
            {capabilities.map(([Icon, text]) => (
              <li key={text} className="flex items-start gap-3 text-sm">
                <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-chrome-line bg-chrome-hover">
                  <Icon className="w-4 h-4 text-white" aria-hidden />
                </span>
                <span className="pt-1">{text}</span>
              </li>
            ))}
          </ul>
        </div>
        <p className="text-xs text-chrome-ink/70">{T.login_footer}</p>
      </aside>

      <main className="flex items-center justify-center px-4 py-10">
        <div className="w-full max-w-sm">
          <div className="lg:hidden flex items-center gap-3 mb-8 text-ink">
            <LogoMark className="w-8 h-8" stroke="rgb(var(--canvas))" />
            <div>
              <p className="text-base font-semibold tracking-tight leading-none">{T.app_brand}</p>
              <p className="text-xs text-muted mt-1">{T.login_subtitle}</p>
            </div>
          </div>

          <h1 className="text-xl font-semibold tracking-tight text-ink">{T.login_title}</h1>
          <p className="text-sm text-muted mt-1 mb-6">{T.login_hint}</p>

          <form onSubmit={submit} className="card p-6 space-y-4" noValidate>
            {error && <Banner tone="bad" title={error} className="mb-0" />}
            <Field label={T.login_username}>
              <Input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" autoFocus required />
            </Field>
            <Field label={T.login_password}>
              <PasswordInput value={password} onChange={setPassword} autoComplete="current-password" required />
            </Field>
            <Button type="submit" variant="primary" className="w-full" loading={loading} disabled={!username || !password}>
              {loading ? T.login_loading : T.login_button}
            </Button>
          </form>
          <p className="text-xs text-muted mt-4 lg:hidden">{T.login_footer}</p>
        </div>
      </main>
    </div>
  );
}

export default Login;
