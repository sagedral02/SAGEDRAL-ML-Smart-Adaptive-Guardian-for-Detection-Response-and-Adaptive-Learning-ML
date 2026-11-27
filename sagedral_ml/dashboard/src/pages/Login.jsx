import React, { useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { login } from '../api/client';
import { useAuth } from '../auth/AuthContext';
import { LogoMark } from '../components/Logo';
import { PasswordInput } from '../components/PasswordFields';
import { Button, Field, Input } from '../components/ui';
import { useTranslation } from '../i18n/hook';
import { apiErrorMessage } from '../lib/errors';

const BACKDROP = {
  background:
    'radial-gradient(1100px 600px at 15% -10%, #7b7fd4 0%, transparent 60%),' +
    'radial-gradient(900px 520px at 105% 110%, #4a2f86 0%, transparent 60%),' +
    '#1b1428',
};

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

  return (
    <div className="min-h-screen flex items-center justify-center px-4" style={BACKDROP}>
      <div className="w-full max-w-sm">
        <div className="flex items-center gap-3 mb-6 text-white">
          <LogoMark className="w-9 h-9" fill="#ffffff" stroke="#241a34" />
          <div>
            <p className="text-lg font-semibold tracking-tight leading-none">{T.app_brand}</p>
            <p className="text-xs text-white/70 mt-1">{T.login_subtitle}</p>
          </div>
        </div>

        <form onSubmit={submit} className="bg-surface rounded-lg shadow-overlay p-6 space-y-4" noValidate>
          <h1 className="text-lg font-semibold">{T.login_title}</h1>
          {error && (
            <div role="alert" className="rounded-md border border-bad/30 bg-bad/5 px-3 py-2 text-sm text-ink">
              {error}
            </div>
          )}
          <Field label={T.login_username}>
            <Input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" autoFocus required />
          </Field>
          <Field label={T.login_password}>
            <PasswordInput value={password} onChange={setPassword} autoComplete="current-password" required />
          </Field>
          <Button type="submit" variant="primary" className="w-full" loading={loading} disabled={!username || !password}>
            {loading ? T.login_loading : T.login_button}
          </Button>
          <p className="text-xs text-muted">{T.login_footer}</p>
        </form>
      </div>
    </div>
  );
}

export default Login;
