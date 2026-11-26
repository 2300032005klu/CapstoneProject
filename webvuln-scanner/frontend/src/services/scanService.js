import api from './api.js'

// --- Auth ---
export const registerUser = (data) => api.post('/auth/register', data)
export const loginUser = (data) => api.post('/auth/login', data)
export const getCurrentUser = () => api.get('/auth/me')

// --- Scans ---
export const createScan = (data) => api.post('/scans', data)
export const listScans = () => api.get('/scans')
export const getScan = (id) => api.get(`/scans/${id}`)
export const startScan = (id) => api.post(`/scans/${id}/start`)
export const cancelScan = (id) => api.post(`/scans/${id}/cancel`)
export const deleteScan = (id) => api.delete(`/scans/${id}`)
export const getScanPages = (id) => api.get(`/scans/${id}/pages`)
export const getScanLogs = (id) => api.get(`/scans/${id}/logs`)

// --- Vulnerabilities ---
export const listVulnerabilities = (scanId) => api.get(`/scans/${scanId}/vulnerabilities`)
export const getVulnerability = (id) => api.get(`/vulnerabilities/${id}`)

// --- Reports ---
export const getReport = (scanId, format, theme = 'light') => api.get(`/scans/${scanId}/report${format === 'pdf' ? '/pdf' : ''}`, {
  responseType: 'blob',
  ...(format === 'pdf' ? {
    params: { theme, fresh: Date.now() },
    headers: { 'Cache-Control': 'no-cache' },
  } : {}),
})
export const getTargetProfiles = () => api.get('/workspace/target-profiles')
export const getEvaluation = () => api.get('/workspace/evaluation')

// --- Dashboard ---
export const getDashboardSummary = () => api.get('/dashboard/summary')

// --- Contact ---
export const createContactRequest = (data) => api.post('/contact', data)
export const listMyContactRequests = () => api.get('/contact')

// --- Administration ---
export const getAdminSummary = () => api.get('/admin/summary')
export const listAdminUsers = (search = '') => api.get('/admin/users', { params: search ? { search } : {} })
export const createAdminUser = (data) => api.post('/admin/users', data)
export const updateAdminUser = (id, data) => api.patch(`/admin/users/${id}`, data)
export const deleteAdminUser = (id) => api.delete(`/admin/users/${id}`)
export const listAdminScans = (filters = {}) => api.get('/admin/scans', { params: filters })
export const getAdminScanDetails = (id) => api.get(`/admin/scans/${id}`)
export const getAdminReport = (id, format, theme = 'light') => api.get(`/admin/scans/${id}/report${format === 'pdf' ? '/pdf' : ''}`, {
  responseType: format === 'pdf' ? 'blob' : 'text',
  ...(format === 'pdf' ? {
    params: { theme, fresh: Date.now() },
    headers: { 'Cache-Control': 'no-cache' },
  } : {}),
})
export const cancelAdminScan = (id) => api.post(`/admin/scans/${id}/cancel`)
export const deleteAdminScan = (id) => api.delete(`/admin/scans/${id}`)
export const getAdminAnalytics = () => api.get('/admin/analytics')
export const getAdminHealth = () => api.get('/admin/health')
export const getAdminTargetProfiles = () => api.get('/admin/target-profiles')
export const listAdminTargetRejections = (filters = {}) => api.get('/admin/target-rejections', { params: filters })
export const listAdminContactRequests = () => api.get('/admin/contact-requests')
export const replyToContactRequest = (id, reply) => api.post(`/admin/contact-requests/${id}/reply`, { reply })
