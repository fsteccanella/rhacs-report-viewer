(function (root) {
  'use strict';

  const normalizeId = id => typeof id === 'string' ? id.trim().toUpperCase() : '';
  const isSupported = id => /^CVE-\d{4}-\d{4,}$/.test(normalizeId(id));
  const text = value => typeof value === 'string' && value.trim() ? value.trim() : null;
  const score = value => typeof value === 'number' && Number.isFinite(value) ? String(value) : text(value);

  function createClient({ fetchImpl = globalThis.fetch, now = () => new Date(), timeoutMs = 15000 } = {}) {
    const cache = new Map(), pending = new Map();
    let generation = 0;

    function result(id, status, message = null) {
      return {
        id, status,
        sourceUrl: isSupported(id) ? 'https://access.redhat.com/hydra/rest/securitydata/cve/' + id + '.json' : null,
        retrievedAt: null, publicDate: null, statement: null, mitigation: null,
        severity: null, cvssScore: null, cvssVector: null, message
      };
    }

    async function request(id) {
      const output = result(id, 'error');
      const controller = new AbortController();
      let timer;
      try {
        // Race explicitly: a custom fetch implementation may ignore abort signals.
        const timeout = new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(new Error('Request timed out'));
          }, timeoutMs);
        });
        const responseData = (async () => {
          const response = await fetchImpl(output.sourceUrl, {
            method: 'GET', credentials: 'omit', referrerPolicy: 'no-referrer', signal: controller.signal
          });
          if (response.status === 404) return { notFound: true };
          if (response.status === 403) throw new Error('Red Hat denied this request (HTTP 403). Open the source URL directly to view the record.');
          if (!response.ok) throw new Error('HTTP ' + response.status);
          const data = await response.json();
          if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Invalid Red Hat response');
          const names = [data.name, data.id].filter(value => value !== undefined && value !== null);
          if (!names.length || names.some(value => normalizeId(value) !== id)) throw new Error('Red Hat response identifier mismatch or missing');
          return { data };
        })();
        const { data, notFound } = await Promise.race([responseData, timeout]);
        output.retrievedAt = now().toISOString();
        if (notFound) {
          output.status = 'not-found';
          output.message = 'No Red Hat record found for this CVE.';
          return output;
        }
        output.status = 'success';
        output.publicDate = text(data.public_date);
        output.statement = Array.isArray(data.statement) ? text(data.statement.map(text).filter(Boolean).join('\n')) : text(data.statement);
        output.mitigation = text(typeof data.mitigation === 'object' && data.mitigation !== null ? data.mitigation.value : data.mitigation);
        output.severity = text(data.threat_severity);
        // Prefer CVSS3 fields when present; otherwise use the legacy CVSS pair.
        const cvss3 = data.cvss3;
        const useV3 = cvss3 && (score(cvss3.cvss3_base_score) !== null || text(cvss3.cvss3_scoring_vector) !== null);
        output.cvssScore = useV3 ? score(cvss3.cvss3_base_score) : score(data.cvss?.cvss_base_score);
        output.cvssVector = useV3 ? text(cvss3.cvss3_scoring_vector) : text(data.cvss?.cvss_scoring_vector);
        return output;
      } catch (error) {
        output.status = 'error';
        output.message = error instanceof TypeError
          ? 'Unable to reach Red Hat. Network access or browser CORS restrictions may be blocking the request. Open the source URL directly to view the record.'
          : error instanceof Error ? error.message : 'Unable to retrieve Red Hat data';
        return output;
      } finally {
        clearTimeout(timer);
      }
    }

    function lookup(value, { refresh = false } = {}) {
      const id = normalizeId(value);
      if (!isSupported(id)) return Promise.resolve(result(id, 'unsupported', 'Only CVE identifiers are supported.'));
      if (pending.has(id)) return pending.get(id);
      if (!refresh && cache.has(id)) return Promise.resolve({ ...cache.get(id) });
      const requestGeneration = generation;
      const promise = request(id).then(output => {
        if (requestGeneration === generation && (output.status === 'success' || output.status === 'not-found')) cache.set(id, { ...output });
        return output;
      }).finally(() => {
        if (requestGeneration === generation && pending.get(id) === promise) pending.delete(id);
      });
      pending.set(id, promise);
      return promise;
    }

    function clear() {
      generation++;
      cache.clear();
      pending.clear();
    }
    return { lookup, clear };
  }

  const api = { isSupported, createClient };
  root.EnrichmentCore = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(globalThis);
