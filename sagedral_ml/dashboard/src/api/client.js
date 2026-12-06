import axios from 'axios';
import { getToken, clearSession } from '../auth/session';

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 15000,
  headers: { 'Content-Type': 'application/json' },
});

api.interceptors.request.use((config) => {
  const token = getToken();
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    // An expired or revoked token ends the session everywhere.
    if (error.response?.status === 401 && !String(error.config?.url || '').includes('/auth/')) {
      clearSession('expired');
    }
    return Promise.reject(error);
  }
);

const data = (promise) => promise.then((res) => res.data);

// Auth and profile
export const login = (username, password) => {
  const form = new URLSearchParams();
  form.set('username', username);
  form.set('password', password);
  return data(api.post('/auth/login', form, { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }));
};
export const logout = () => data(api.post('/auth/logout'));
export const getMe = () => data(api.get('/auth/me'));
export const updateMe = (payload) => data(api.put('/auth/me', payload));
export const changePassword = (payload) => data(api.post('/auth/change-password', payload));

// Status and statistics
export const getStatus = () => data(api.get('/status/details'));
export const getCaptureStats = () => data(api.get('/capture/stats'));
export const getSummary = (params) => data(api.get('/stats/summary', { params }));
export const getTrafficStats = (params) => data(api.get('/traffic/stats', { params }));

// Alerts
export const getAlerts = (params) => data(api.get('/alerts', { params }));
export const getAlertNotifications = (params) => data(api.get('/alerts/notifications', { params }));
export const submitAlertFeedback = (alertId, payload) => data(api.post(`/alerts/${encodeURIComponent(alertId)}/feedback`, payload));
export const closeAlert = (alertId) => data(api.post(`/alerts/${encodeURIComponent(alertId)}/close`));
export const downloadAlertsCSV = async (params = {}) => {
  const response = await api.get('/alerts/export.csv', { params, responseType: 'blob' });
  const url = URL.createObjectURL(response.data);
  const link = document.createElement('a');
  link.href = url;
  link.download = `sagedral-alerts-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
};

// Blocking and whitelist
export const getBlockedIPs = (params) => data(api.get('/blocked-ips', { params }));
export const blockIP = (payload) => data(api.post('/blocked-ips', payload));
export const unblockIP = (ip) =>
  String(ip).includes('/')
    ? data(api.delete(`/blocked-ips/networks/${String(ip).split('/').map(encodeURIComponent).join('/')}`))
    : data(api.delete(`/blocked-ips/${encodeURIComponent(ip)}`));
export const getWhitelist = () => data(api.get('/whitelist'));
export const addWhitelist = (payload) => data(api.post('/whitelist', payload));
export const removeWhitelist = (entry) =>
  data(api.delete(`/whitelist/${String(entry).split('/').map(encodeURIComponent).join('/')}`));
export const getIgnoredAddresses = () => data(api.get('/ignored-addresses'));
export const addIgnoredAddress = (payload) => data(api.post('/ignored-addresses', payload));
export const removeIgnoredAddress = (entry) =>
  data(api.delete(`/ignored-addresses/${String(entry).split('/').map(encodeURIComponent).join('/')}`));

// Configuration
export const getConfig = () => data(api.get('/config'));
export const getConfigSchema = () => data(api.get('/config/schema'));
export const updateConfig = (config) => data(api.put('/config', { config }));

// Model
export const getModelInfo = () => data(api.get('/model/info'));
export const getModelDrift = () => data(api.get('/model/drift'));
export const reloadModel = () => data(api.post('/model/reload'));

// Training datasets (admin)
export const getDatasets = () => data(api.get('/model/datasets'));
export const uploadDataset = (file, onProgress) => {
  const form = new FormData();
  form.append('file', file);
  return data(
    api.post('/model/datasets/upload', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
      timeout: 0, // large ZIPs
      onUploadProgress: (event) => onProgress?.(event.total ? Math.round((event.loaded / event.total) * 100) : 0),
    })
  );
};
export const deleteDataset = (name) => data(api.delete(`/model/datasets/${encodeURIComponent(name)}`));
export const startTraining = (payload) => data(api.post('/model/train', payload));
export const getTrainingStatus = () => data(api.get('/model/train/status'));
export const getCampaignStatus = () => data(api.get('/campaign/status'));
export const startCampaignRetrain = (payload = {}) => data(api.post('/campaign/retrain', payload));

// Users and audit
export const getUsers = (params) => data(api.get('/users', { params }));
export const createUser = (payload) => data(api.post('/users', payload));
export const updateUser = (userId, payload) => data(api.put(`/users/${userId}`, payload));
export const deleteUser = (userId) => data(api.delete(`/users/${userId}`));
export const resetUserPassword = (userId, payload) => data(api.post(`/users/${userId}/reset-password`, payload));
export const unlockUser = (userId) => data(api.post(`/users/${userId}/unlock`));
export const getAuditLogs = (params) => data(api.get('/audit-logs', { params }));

export default api;
