import React from 'react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '../auth/AuthContext';

export function ProtectedRoute({ children }) {
  const location = useLocation();
  const { token, user } = useAuth();
  if (!token) return <Navigate to="/login" state={{ from: location }} replace />;
  // An admin-issued password reset must be completed before anything else.
  if (user?.must_change_password && location.pathname !== '/profile') {
    return <Navigate to="/profile#password" replace />;
  }
  return children;
}

export function RoleRoute({ roles, children }) {
  const { role } = useAuth();
  if (!roles.includes(role)) return <Navigate to="/" replace />;
  return children;
}

export default ProtectedRoute;
