import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Toaster } from 'react-hot-toast';
import { AuthProvider } from './auth/AuthContext';
import { RealtimeProvider } from './realtime/RealtimeContext';
import { ThemeProvider } from './theme/ThemeContext';
import { AppShell } from './components/AppShell';
import { ProtectedRoute, RoleRoute } from './components/ProtectedRoute';
import { Login } from './pages/Login';
import { Overview } from './pages/Overview';
import { Alerts } from './pages/Alerts';
import { BlockedIPs } from './pages/BlockedIPs';
import { Traffic } from './pages/Traffic';
import { Settings } from './pages/Settings';
import { ModelInfo } from './pages/ModelInfo';
import { Audit } from './pages/Audit';
import { Users } from './pages/Users';
import { Profile } from './pages/Profile';
import { TrainingData } from './pages/TrainingData';

const toastOptions = {
  style: {
    background: 'rgb(var(--surface))',
    color: 'rgb(var(--ink))',
    border: '1px solid rgb(var(--line))',
    boxShadow: '0 8px 24px rgb(var(--shadow) / 0.18)',
    fontSize: '14px',
    maxWidth: '420px',
  },
  duration: 4500,
};

const admin = (element) => <RoleRoute roles={['admin']}>{element}</RoleRoute>;

export default function App() {
  return (
    <ThemeProvider>
      <BrowserRouter>
        <AuthProvider>
          <RealtimeProvider>
            <Toaster position="bottom-right" toastOptions={toastOptions} />
            <Routes>
              <Route path="/login" element={<Login />} />
              <Route
                path="*"
                element={
                  <ProtectedRoute>
                    <AppShell>
                      <Routes>
                        <Route path="/" element={<Overview />} />
                        <Route path="/alerts" element={<Alerts />} />
                        <Route path="/traffic" element={<Traffic />} />
                        <Route path="/model" element={<ModelInfo />} />
                        <Route path="/blocked-ips" element={<BlockedIPs />} />
                        <Route path="/profile" element={<Profile />} />
                        <Route path="/settings" element={admin(<Settings />)} />
                        <Route path="/training" element={admin(<TrainingData />)} />
                        <Route path="/users" element={admin(<Users />)} />
                        <Route path="/audit" element={admin(<Audit />)} />
                        <Route path="*" element={<Navigate to="/" replace />} />
                      </Routes>
                    </AppShell>
                  </ProtectedRoute>
                }
              />
            </Routes>
          </RealtimeProvider>
        </AuthProvider>
      </BrowserRouter>
    </ThemeProvider>
  );
}
