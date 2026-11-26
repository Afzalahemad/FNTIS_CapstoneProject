import axios from 'axios';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api';

const api = axios.create({
  baseURL: API_BASE,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Centralized Token Management
const TOKEN_KEY = 'netpulse_token';
const USER_KEY = 'netpulse_user';

export const getStoredToken = () => localStorage.getItem(TOKEN_KEY);
export const setStoredToken = (token) => localStorage.setItem(TOKEN_KEY, token);
export const removeStoredAuth = () => {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
};

// Attach JWT Bearer Token to every outgoing request
api.interceptors.request.use((config) => {
  const token = getStoredToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
}, (error) => Promise.reject(error));

// Global Response Interceptor (Catch 401 Unauthenticated & Session Expiration)
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      // Do not clear and redirect on explicit login/auth failures
      const isLoginRequest = error.config && error.config.url && error.config.url.includes('/auth/login');
      if (!isLoginRequest) {
        removeStoredAuth();
        if (window.location.pathname !== '/login' && window.location.pathname !== '/register') {
          window.location.href = '/login';
        }
      }
    }
    return Promise.reject(error);
  }
);

/**
 * Universal authenticated Blob file downloader
 * Executes GET request with Bearer authorization and responseType: 'blob'
 */
export const downloadBlobFile = async (url, defaultFilename = 'network_capture.pcap') => {
  try {
    const response = await api.get(url, {
      responseType: 'blob',
    });

    let filename = defaultFilename;
    const disposition = response.headers['content-disposition'];
    if (disposition) {
      const filenameMatch = disposition.match(/filename[^;=\n]*=((['"]).*?\2|[^;\n]*)/);
      if (filenameMatch && filenameMatch[1]) {
        filename = filenameMatch[1].replace(/['"]/g, '').trim();
      }
    }

    const contentType = response.headers['content-type'] || 'application/vnd.tcpdump.pcap';
    const blob = new Blob([response.data], { type: contentType });
    const downloadUrl = window.URL.createObjectURL(blob);

    const link = document.createElement('a');
    link.href = downloadUrl;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.URL.revokeObjectURL(downloadUrl);

    return { success: true, filename };
  } catch (error) {
    let errorMessage = 'Failed to download file.';
    if (error.response) {
      if (error.response.data instanceof Blob) {
        try {
          const text = await error.response.data.text();
          const parsed = JSON.parse(text);
          errorMessage = parsed.detail || errorMessage;
        } catch {
          errorMessage = `Download failed (HTTP ${error.response.status}).`;
        }
      } else if (error.response.data && error.response.data.detail) {
        errorMessage = error.response.data.detail;
      } else if (error.response.status === 401) {
        errorMessage = 'Session expired or authentication required.';
      } else if (error.response.status === 403) {
        errorMessage = 'You do not have permission to download this file.';
      } else if (error.response.status === 404) {
        errorMessage = 'Requested file not found on server.';
      }
    }
    const err = new Error(errorMessage);
    err.status = error.response?.status;
    throw err;
  }
};

export const authService = {
  login: (data) => api.post('/auth/login', data),
  register: (data) => api.post('/auth/register', data),
  getMe: () => api.get('/auth/me'),
};

export const interfaceService = {
  list: () => api.get('/interfaces'),
};

export const captureService = {
  start: (data) => api.post('/capture/start', data),
  stop: () => api.post('/capture/stop'),
  pause: () => api.post('/capture/pause'),
  resume: () => api.post('/capture/resume'),
  getStatus: () => api.get('/capture/status'),
  getSessions: () => api.get('/capture/sessions'),
  getSession: (id) => api.get(`/capture/sessions/${id}`),
  downloadSession: (id, filename) => downloadBlobFile(`/capture/sessions/${id}/download`, filename || `session_${id}.pcap`),
  downloadSessionUrl: (id) => {
    const token = getStoredToken();
    return token ? `${API_BASE}/capture/sessions/${id}/download?token=${encodeURIComponent(token)}` : `${API_BASE}/capture/sessions/${id}/download`;
  },
};

export const pcapService = {
  upload: (formData, onProgress) => api.post('/pcap/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
    onUploadProgress: onProgress,
  }),
  listFiles: () => api.get('/pcap/files'),
  getFile: (id) => api.get(`/pcap/files/${id}`),
  getJobs: (id) => api.get(`/pcap/files/${id}/jobs`),
  downloadFile: (id, filename) => downloadBlobFile(`/pcap/files/${id}/download`, filename || `capture_${id}.pcap`),
  downloadUrl: (id) => {
    const token = getStoredToken();
    return token ? `${API_BASE}/pcap/files/${id}/download?token=${encodeURIComponent(token)}` : `${API_BASE}/pcap/files/${id}/download`;
  },
  deleteFile: (id) => api.delete(`/pcap/files/${id}`),
};

export const packetService = {
  list: (params) => api.get('/packets', { params }),
  getDetail: (pcapFileId, packetId) => api.get(`/packets/${pcapFileId}/${packetId}`),
};

export const flowService = {
  list: (params) => api.get('/flows', { params }),
  get: (id) => api.get(`/flows/${id}`),
};

export const searchService = {
  searchPackets: (data) => api.post('/search/packets', data),
  getHistory: () => api.get('/search/history'),
};

export const analyticsService = {
  getOverview: () => api.get('/analytics/overview'),
  getProtocols: () => api.get('/analytics/protocols'),
  getTopIps: () => api.get('/analytics/top-ips'),
  getTrafficTimeline: () => api.get('/analytics/traffic-timeline'),
  getSizeDistribution: () => api.get('/analytics/size-distribution'),
};

export const alertService = {
  list: (params) => api.get('/alerts', { params }),
  get: (id) => api.get(`/alerts/${id}`),
  updateStatus: (id, data) => api.patch(`/alerts/${id}`, data),
  addNote: (id, data) => api.post(`/alerts/${id}/notes`, data),
  getNotes: (id) => api.get(`/alerts/${id}/notes`),
};

export const reportService = {
  getSummary: () => api.get('/reports/summary'),
  generate: (data) => api.post('/reports/generate', data),
  downloadReport: (filename) => downloadBlobFile(`/reports/download/${filename}`, filename || 'report.pdf'),
  downloadUrl: (filename) => {
    const token = getStoredToken();
    return token ? `${API_BASE}/reports/download/${filename}?token=${encodeURIComponent(token)}` : `${API_BASE}/reports/download/${filename}`;
  },
};

export const settingsService = {
  getSettings: () => api.get('/settings'),
  updateSetting: (key, data) => api.put(`/settings/${key}`, data),
};

export const userService = {
  list: () => api.get('/users'),
  create: (data) => api.post('/users', data),
  update: (id, data) => api.patch(`/users/${id}`, data),
  deleteUser: (id) => api.delete(`/users/${id}`),
};

export default api;
