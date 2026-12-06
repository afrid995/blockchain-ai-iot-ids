/**
 * API client module for interacting with the FastAPI backend.
 *
 * Configurable via VITE_API_BASE_URL environment variable.
 * Does not communicate directly with Ethereum RPC or ML binaries.
 */

const BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000';

class ApiError extends Error {
  constructor(message, status, detail = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
  }
}

async function request(endpoint, options = {}) {
  const url = `${BASE_URL}${endpoint}`;
  const config = {
    headers: {
      'Content-Type': 'application/json',
      ...options.headers,
    },
    ...options,
  };

  try {
    const response = await fetch(url, config);
    let data;
    try {
      data = await response.json();
    } catch {
      data = null;
    }

    if (!response.ok) {
      const detail = data?.detail || response.statusText || 'Unknown error';
      throw new ApiError(
        typeof detail === 'string' ? detail : JSON.stringify(detail),
        response.status,
        data
      );
    }

    return data;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    // Network failure or connection refused
    throw new ApiError(
      `Cannot connect to backend service at ${BASE_URL}. Ensure the FastAPI server is running.`,
      0,
      { originalError: err.message }
    );
  }
}

export const api = {
  getHealth: () => request('/health'),
  getModelStatus: (target = 'stage1') => request(`/model/status?target=${encodeURIComponent(target)}`),
  verifyModel: (target = 'stage1') => request(`/model/verify?target=${encodeURIComponent(target)}`, { method: 'POST' }),
  loadModel: (target = null) => {
    const query = target ? `?target=${encodeURIComponent(target)}` : '';
    return request(`/model/load${query}`, { method: 'POST' });
  },
  resetModelSession: () => request('/model/session/reset', { method: 'POST' }),
  predict: (features) =>
    request('/predict', {
      method: 'POST',
      body: JSON.stringify({ features }),
    }),
  predictHierarchical: (features) =>
    request('/predict/hierarchical', {
      method: 'POST',
      body: JSON.stringify({ features }),
    }),
  runSecurityScenario: (scenario) =>
    request('/security/test-scenario', {
      method: 'POST',
      body: JSON.stringify({ scenario }),
    }),
  simulateModelReplacement: () => request('/demo/model-replacement', { method: 'POST' }),
  resetModelReplacement: () => request('/demo/model-replacement/reset', { method: 'POST' }),
  simulateUnregisteredVersion: () => request('/demo/unregistered-version', { method: 'POST' }),
  getAuditSummary: () => request('/audit/summary'),
  getAuditEvents: (limit = 20, offset = 0, eventType = null) => {
    let query = `?limit=${limit}&offset=${offset}`;
    if (eventType) {
      query += `&event_type=${encodeURIComponent(eventType)}`;
    }
    return request(`/audit/events${query}`);
  },
  getAllAuditEvents: async (pageSize = 500, maxEvents = 2000) => {
    const firstPage = await api.getAuditEvents(pageSize, 0, null);
    const total = firstPage?.total || 0;
    const seenIds = new Set();
    let allEvents = [];
    for (const ev of (Array.isArray(firstPage?.events) ? firstPage.events : [])) {
      if (ev?.event_id) {
        if (seenIds.has(ev.event_id)) continue;
        seenIds.add(ev.event_id);
      }
      allEvents.push(ev);
    }

    let currentOffset = pageSize;
    while (allEvents.length < total && allEvents.length < maxEvents && currentOffset < total) {
      const nextPage = await api.getAuditEvents(pageSize, currentOffset, null);
      const nextBatch = Array.isArray(nextPage?.events) ? nextPage.events : [];
      if (nextBatch.length === 0) break;
      for (const ev of nextBatch) {
        if (ev?.event_id) {
          if (seenIds.has(ev.event_id)) continue;
          seenIds.add(ev.event_id);
        }
        allEvents.push(ev);
        if (allEvents.length >= maxEvents) break;
      }
      currentOffset += pageSize;
    }

    if (allEvents.length > maxEvents) {
      allEvents = allEvents.slice(0, maxEvents);
    }

    return {
      events: allEvents,
      total,
      limit: allEvents.length,
      offset: 0,
      maxEvents,
      truncated: total > allEvents.length,
    };
  },
  getAuditEvent: (eventId) => request(`/audit/events/${encodeURIComponent(eventId)}`),
  getDatasetInfo: () => request('/dataset/info'),
  getDatasetRecords: ({ page = 1, pageSize = 25, proto = '', service = '', state = '', search = '' } = {}) => {
    const params = new URLSearchParams();
    params.set('page', page);
    params.set('page_size', pageSize);
    if (proto) params.set('proto', proto);
    if (service) params.set('service', service);
    if (state) params.set('state', state);
    if (search) params.set('search', search);
    return request(`/dataset/records?${params.toString()}`);
  },
  getDatasetRecord: (index) => request(`/dataset/records/${encodeURIComponent(index)}`),
  getRandomDatasetRecord: () => request('/dataset/random'),
};

export { ApiError, BASE_URL };
