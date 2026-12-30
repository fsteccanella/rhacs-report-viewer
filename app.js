/* Local report UI with explicit per-CVE vendor lookups. Source content is rendered as text. */
(function () {
  'use strict';
  const $ = id => document.getElementById(id);
  const controls = ['search', 'severity', 'namespace', 'fixable', 'kev', 'ransomware', 'min-epss', 'reset'];
  const state = { rows: [], headers: [], filtered: [], page: 1, pageSize: 50, loaded: false, busy: false, fileName: '', sortKey: '', sortDirection: 'ascending' };
  const format = new Intl.NumberFormat();
  let searchTimer;
  let lastDetailTrigger;
  const enrichmentClient = window.EnrichmentCore ? window.EnrichmentCore.createClient() : null;
  const vendorResults = new Map();
  const vendorPending = new Map();
  let reportGeneration = 0;
  let detailToken = 0;
  let detailId = '';
  const text = (tag, value, className) => {
    const node = document.createElement(tag);
    node.textContent = value;
    if (className) node.className = className;
    return node;
  };
  const truth = value => String(value || '').trim().toLowerCase() === 'true';
  const display = value => value === undefined || value === null || value === '' ? '—' : String(value);

  const naturalOrder = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });
  const severityOrder = { critical: 0, high: 1, important: 2, moderate: 3, medium: 4, low: 5, negligible: 6, unknown: 7 };
  const sortFields = {
    id: ['CVE'], component: ['Component', 'Component Version'],
    workload: ['Deployment', 'Namespace', 'Cluster'], fixed: ['CVE Fixed In']
  };

  function numericValue(value) {
    const source = String(value ?? '').trim();
    return source !== '' && Number.isFinite(Number(source)) ? Number(source) : null;
  }

  function flagValue(value) {
    const source = String(value ?? '').trim().toLowerCase();
    return source === 'true' ? 1 : source === 'false' ? 0 : null;
  }

  function sortRows(rows, key, direction) {
    if (!key) return rows.slice();
    const sign = direction === 'descending' ? -1 : 1;
    return rows.slice().sort((a, b) => {
      if (key === 'cvss' || key === 'epss' || key === 'kev') {
        const field = key === 'cvss' ? 'CVSS' : key === 'epss' ? 'EPSS Probability Percentage' : 'CISA KEV';
        const convert = key === 'kev' ? flagValue : numericValue;
        const left = convert(a[field]);
        const right = convert(b[field]);
        // Missing/invalid values stay last regardless of direction; zero is valid.
        if (left === null || right === null) return left === right ? 0 : left === null ? 1 : -1;
        return (left - right) * sign;
      }
      if (key === 'severity') {
        const rank = value => severityOrder[String(value ?? '').trim().toLowerCase()] ?? 8;
        return (rank(a.Severity) - rank(b.Severity)) * sign;
      }
      for (const field of sortFields[key]) {
        const result = naturalOrder.compare(String(a[field] ?? ''), String(b[field] ?? ''));
        if (result) return result * sign;
      }
      return 0;
    });
  }

  function updateSortHeaders() {
    document.querySelectorAll('.sort-button').forEach(button => {
      const active = button.dataset.sort === state.sortKey;
      button.closest('th').setAttribute('aria-sort', active ? state.sortDirection : 'none');
      button.querySelector('.sort-indicator').textContent = active ? (state.sortDirection === 'ascending' ? '↑' : '↓') : '↕';
      const next = active && state.sortDirection === 'ascending' ? 'descending' : 'ascending';
      button.setAttribute('aria-label', button.dataset.label + ': ' + (active ? 'sorted ' + state.sortDirection : 'not sorted') + '. Sort ' + next + '.');
      button.disabled = state.busy || !state.loaded;
    });
  }

  function setBusy(busy) {
    state.busy = busy;
    updateSortHeaders();
    $('file-input').disabled = busy;
    $('drop-zone').setAttribute('aria-busy', String(busy));
    controls.forEach(id => { $(id).disabled = busy || !state.loaded; });
    $('export').disabled = busy || !state.filtered.length;
    $('previous').disabled = busy || state.page <= 1;
    $('next').disabled = busy || state.page >= Math.ceil(state.filtered.length / state.pageSize);
  }

  function fillOptions(id, field, initialLabel) {
    const select = $(id);
    select.replaceChildren(new Option(initialLabel, ''));
    const values = Array.from(new Set(state.rows.map(row => row[field]).filter(value => value !== undefined && value !== '')));
    const rank = { critical: 0, high: 1, important: 2, moderate: 3, medium: 4, low: 5, negligible: 6, unknown: 7 };
    values.sort((a, b) => {
      if (field === 'Severity') {
        const difference = (rank[a.trim().toLowerCase()] ?? 8) - (rank[b.trim().toLowerCase()] ?? 8);
        if (difference) return difference;
      }
      return a.localeCompare(b);
    });
    values.forEach(value => select.add(new Option(value, value)));
  }

  function updateSummary() {
    const summary = window.ReportCore.summarize(state.rows);
    ['findings', 'cves', 'workloads', 'critical', 'kev', 'fixable'].forEach(key => {
      $('stat-' + key).textContent = format.format(summary[key]);
    });
    $('overview-caption').textContent = 'FULL SOURCE REPORT · BEFORE FILTERS';
    $('secondary-summary').textContent = format.format(summary.images) + ' unique images · ' + format.format(summary.ransomware) + ' ransomware-tagged source rows · Workloads are unique cluster / namespace / deployment combinations.';
  }

  function getFilters() {
    return { search: $('search').value, severity: $('severity').value, namespace: $('namespace').value, fixable: $('fixable').value, kev: $('kev').checked, ransomware: $('ransomware').checked, minEpss: $('min-epss').value };
  }

  function applyFilters() {
    clearTimeout(searchTimer);
    if (!state.loaded) return;
    const epss = $('min-epss');
    if (!epss.checkValidity()) {
      epss.setAttribute('aria-invalid', 'true');
      epss.reportValidity();
      return;
    }
    epss.removeAttribute('aria-invalid');
    state.filtered = sortRows(window.ReportCore.filterRows(state.rows, getFilters()), state.sortKey, state.sortDirection);
    state.page = 1;
    render();
    $('status').textContent = format.format(state.filtered.length) + ' of ' + format.format(state.rows.length) + ' source rows match.';
  }

  function resetFilters() {
    ['search', 'severity', 'namespace', 'fixable', 'min-epss'].forEach(id => { $(id).value = ''; });
    $('kev').checked = false;
    $('ransomware').checked = false;
    $('min-epss').removeAttribute('aria-invalid');
    applyFilters();
  }

  function severityBadge(value) {
    const badge = text('span', display(value), 'severity-badge');
    const normalized = String(value || '').trim().toLowerCase().replace(/_severity$/, '');
    badge.dataset.level = normalized;
    return badge;
  }

  function addCell(row, value, className) {
    const cell = text('td', display(value), className);
    row.append(cell);
    return cell;
  }

  function render() {
    updateSortHeaders();
    const count = state.filtered.length;
    const pages = Math.ceil(count / state.pageSize);
    state.page = Math.max(1, Math.min(state.page, pages || 1));
    const start = (state.page - 1) * state.pageSize;
    const end = Math.min(start + state.pageSize, count);
    const fragment = document.createDocumentFragment();
    state.filtered.slice(start, end).forEach(finding => {
      const row = document.createElement('tr');
      const idCell = document.createElement('td');
      const button = text('button', display(finding.CVE), 'finding-id');
      button.type = 'button';
      button.setAttribute('aria-label', 'View ' + display(finding.CVE) + ' in ' + display(finding.Deployment));
      button.addEventListener('click', () => showDetail(finding, button));
      idCell.append(button);
      row.append(idCell);
      const severityCell = document.createElement('td');
      severityCell.append(severityBadge(finding.Severity));
      row.append(severityCell);
      const component = document.createElement('td');
      component.append(text('span', display(finding.Component), 'cell-primary'), text('span', display(finding['Component Version']), 'cell-secondary mono'));
      row.append(component);
      const workload = document.createElement('td');
      workload.append(text('span', display(finding.Deployment), 'cell-primary'), text('span', display(finding.Namespace), 'cell-secondary'));
      row.append(workload);
      addCell(row, finding['CVE Fixed In'], 'mono');
      addCell(row, finding.CVSS, 'numeric mono');
      const epss = finding['EPSS Probability Percentage'];
      addCell(row, epss === undefined || epss === '' ? '—' : epss + '%', 'numeric mono');
      const kev = document.createElement('td');
      kev.append(text('span', truth(finding['CISA KEV']) ? 'Yes' : display(finding['CISA KEV']), truth(finding['CISA KEV']) ? 'kev-yes' : 'muted'));
      row.append(kev);
      fragment.append(row);
    });
    $('results-body').replaceChildren(fragment);
    $('match-count').textContent = format.format(count);
    $('result-caption').textContent = state.loaded ? format.format(count) + ' matching source rows / ' + format.format(state.rows.length) + ' total' : 'No report loaded';
    $('empty-state').hidden = count > 0;
    $('empty-title').textContent = state.loaded ? (state.rows.length ? 'No findings match these filters.' : 'This report has no source findings.') : 'No report loaded';
    $('empty-description').textContent = state.loaded ? (state.rows.length ? 'Try a broader search or clear your filters to see all source rows.' : 'Choose another RHACS CSV or ZIP report to view source findings.') : 'Choose an RHACS CSV or ZIP export to view source findings.';
    $('empty-reset').hidden = !state.loaded || !state.rows.length || count > 0;
    $('page-description').textContent = count ? format.format(start + 1) + '–' + format.format(end) + ' of ' + format.format(count) + ' rows' : 'No rows to display';
    $('page-number').textContent = 'Page ' + (pages ? state.page : 0) + ' of ' + pages;
    $('previous').disabled = state.busy || state.page <= 1;
    $('next').disabled = state.busy || state.page >= pages;
    $('export').disabled = state.busy || !count;
  }

  function safeLink(value) {
    try {
      const url = new URL(value);
      return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : null;
    } catch (_) { return null; }
  }

  function renderVendor(result, cached) {
    const supported = window.EnrichmentCore && window.EnrichmentCore.isSupported(detailId);
    const pending = vendorPending.has(detailId);
    const button = $('fetch-vendor');
    const fields = $('vendor-fields');
    fields.replaceChildren();
    fields.hidden = true;
    $('vendor-context').setAttribute('aria-busy', String(pending));
    $('vendor-cache').hidden = !cached;
    $('vendor-cache').textContent = cached ? 'CACHED IN MEMORY' : '';
    button.disabled = !supported || !enrichmentClient || pending;
    button.textContent = pending ? 'Fetching Red Hat context…' : result && result.status === 'error' ? 'Retry Red Hat context' : result ? 'Refresh Red Hat context' : 'Fetch Red Hat context';
    $('vendor-status').dataset.state = result ? result.status : '';
    if (!enrichmentClient) {
      $('vendor-status').textContent = 'Red Hat lookup is unavailable. Keep enrichment-core.js beside index.html and reopen this page.';
      return;
    }
    if (!supported) {
      $('vendor-status').textContent = 'Unsupported identifier. Red Hat lookup accepts CVE identifiers only (CVE-year-4 or more digits), not GHSA or other IDs. No request was sent.';
      return;
    }
    if (pending) {
      $('vendor-status').textContent = 'Requesting Red Hat context for ' + detailId + '…';
      return;
    }
    if (!result) {
      $('vendor-status').textContent = 'Not fetched. No external request has been made for this finding.';
      return;
    }
    const messages = {
      success: 'Red Hat context ' + (cached ? 'available from memory.' : 'retrieved.') + ' Shown separately from the source report.',
      'not-found': 'No Red Hat record was found for this CVE. This does not mean the finding or workload is unaffected.',
      error: 'Red Hat context could not be retrieved. Retry when available; the source finding remains unchanged.',
      unsupported: 'This identifier is not supported by the Red Hat CVE lookup. The source finding remains unchanged.'
    };
    $('vendor-status').textContent = (messages[result.status] || messages.error) + (result.message ? ' ' + result.message : '');
    const entries = result.status === 'success' ? [
      ['Disclosure date', result.publicDate], ['Vendor statement', result.statement],
      ['Mitigation', result.mitigation], ['Red Hat severity', result.severity],
      ['Red Hat CVSS score', result.cvssScore], ['Red Hat CVSS vector', result.cvssVector]
    ] : [];
    if (result.sourceUrl) entries.push(['Source API', result.sourceUrl]);
    if (result.retrievedAt) entries.push(['Retrieved at', result.retrievedAt]);
    entries.forEach(([label, value]) => {
      const wrapper = text('div', '', 'detail-row');
      const description = text('dd', value === null || value === undefined || value === '' ? 'Not provided' : String(value));
      const href = label === 'Source API' ? safeLink(value) : null;
      if (href) {
        const link = text('a', String(value));
        link.href = href;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        description.replaceChildren(link);
      }
      wrapper.append(text('dt', label), description);
      fields.append(wrapper);
    });
    fields.hidden = !entries.length;
  }

  function observeVendor(promise, id, token, generation) {
    promise.then(result => {
      if (generation !== reportGeneration || token !== detailToken || id !== detailId || !$('detail-dialog').open) return;
      renderVendor(result, false);
    });
  }

  function fetchVendor() {
    const id = detailId;
    if (!enrichmentClient || !window.EnrichmentCore.isSupported(id) || vendorPending.has(id)) return;
    const generation = reportGeneration;
    const token = detailToken;
    // Only this click handler invokes lookup. Opening a dialog never starts a request.
    const promise = Promise.resolve().then(() => enrichmentClient.lookup(id, { refresh: vendorResults.has(id) })).catch(() => ({
      id, status: 'error', message: 'The request failed or was blocked by the browser. Check your connection and retry.'
    })).then(result => {
      if (!result || !['success', 'not-found', 'error', 'unsupported'].includes(result.status)) {
        result = { id, status: 'error', message: 'The lookup returned an unexpected response. Please retry.' };
      }
      if (generation === reportGeneration) {
        vendorPending.delete(id);
        vendorResults.set(id, result);
      }
      return result;
    });
    vendorPending.set(id, promise);
    renderVendor(null, false);
    observeVendor(promise, id, token, generation);
  }

  function showDetail(finding, trigger) {
    detailToken++;
    detailId = String(finding.CVE || '').trim().toUpperCase();
    lastDetailTrigger = trigger;
    $('detail-title').textContent = display(finding.CVE);
    $('detail-meta').replaceChildren(severityBadge(finding.Severity), text('span', display(finding.Namespace) + ' / ' + display(finding.Deployment)));
    const fragment = document.createDocumentFragment();
    state.headers.forEach(header => {
      const wrapper = text('div', '', 'detail-row');
      const value = display(finding[header]);
      const description = document.createElement('dd');
      const href = ['Reference', 'Advisory Link'].includes(header) ? safeLink(value) : null;
      if (href) {
        const link = text('a', value);
        link.href = href;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        description.append(link);
      } else description.textContent = value;
      wrapper.append(text('dt', header), description);
      fragment.append(wrapper);
    });
    $('detail-fields').replaceChildren(fragment);
    renderVendor(vendorResults.get(detailId), vendorResults.has(detailId));
    $('detail-dialog').showModal();
    if (vendorPending.has(detailId)) observeVendor(vendorPending.get(detailId), detailId, detailToken, reportGeneration);
    $('detail-dialog').scrollTop = 0;
    $('close-detail').focus();
  }

  async function loadFile(file) {
    if (!file || state.busy) return;
    $('error').hidden = true;
    $('error').textContent = '';
    if (!window.ReportCore) {
      $('error').textContent = 'The report reader could not be loaded. Keep report-core.js beside index.html and reopen this page.';
      $('error').hidden = false;
      return;
    }
    setBusy(true);
    $('status').textContent = 'Reading ' + file.name + ' locally…';
    try {
      // Allow the busy state to paint before parsing a large CSV.
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const report = await window.ReportCore.readFile(file);
      reportGeneration++;
      detailToken++;
      detailId = '';
      vendorResults.clear();
      vendorPending.clear();
      if (enrichmentClient) enrichmentClient.clear();
      if ($('detail-dialog').open) $('detail-dialog').close();
      state.sortKey = '';
      state.sortDirection = 'ascending';
      state.rows = report.rows;
      state.headers = report.headers;
      state.fileName = report.fileName || file.name;
      state.loaded = true;
      fillOptions('severity', 'Severity', 'All severities');
      fillOptions('namespace', 'Namespace', 'All namespaces');
      updateSummary();
      $('import-title').textContent = 'Report loaded';
      $('import-description').textContent = 'Drop another CSV or ZIP here to replace this report.';
      $('file-name').textContent = state.fileName;
      $('file-name').hidden = false;
      resetFilters();
      $('status').textContent = 'Loaded ' + format.format(state.rows.length) + ' source rows from ' + state.fileName + '. Report data stays in this browser; optional Red Hat lookups send only a selected CVE after your click.';
    } catch (error) {
      $('status').textContent = '';
      $('error').textContent = 'Could not open this report. ' + (error && error.message ? error.message : 'Please choose a valid RHACS CSV or ZIP.') + (state.loaded ? ' Your previous report is still available.' : '');
      $('error').hidden = false;
    } finally {
      setBusy(false);
      $('file-input').value = '';
    }
  }

  $('file-input').addEventListener('change', event => loadFile(event.target.files[0]));
  let dragDepth = 0;
  document.addEventListener('dragover', event => { if (Array.from(event.dataTransfer.types).includes('Files')) event.preventDefault(); });
  document.addEventListener('drop', event => { if (Array.from(event.dataTransfer.types).includes('Files')) event.preventDefault(); });
  $('drop-zone').addEventListener('dragenter', event => { event.preventDefault(); dragDepth++; if (!state.busy) $('drop-zone').classList.add('drag-over'); });
  $('drop-zone').addEventListener('dragover', event => { event.preventDefault(); event.dataTransfer.dropEffect = state.busy ? 'none' : 'copy'; });
  $('drop-zone').addEventListener('dragleave', () => { dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) $('drop-zone').classList.remove('drag-over'); });
  $('drop-zone').addEventListener('drop', event => {
    event.preventDefault();
    dragDepth = 0;
    $('drop-zone').classList.remove('drag-over');
    if (event.dataTransfer.files.length > 1) {
      $('error').textContent = 'Choose one CSV or ZIP report at a time.';
      $('error').hidden = false;
      return;
    }
    loadFile(event.dataTransfer.files[0]);
  });
  document.querySelectorAll('.sort-button').forEach(button => button.addEventListener('click', () => {
    if (!state.loaded || state.busy) return;
    if (!$('min-epss').checkValidity()) { $('min-epss').reportValidity(); return; }
    state.sortDirection = state.sortKey === button.dataset.sort && state.sortDirection === 'ascending' ? 'descending' : 'ascending';
    state.sortKey = button.dataset.sort;
    applyFilters();
    $('status').textContent = format.format(state.filtered.length) + ' matching source rows. Sorted by ' + button.dataset.label + ', ' + state.sortDirection + '.';
  }));
  $('search').addEventListener('input', () => { clearTimeout(searchTimer); searchTimer = setTimeout(applyFilters, 160); });
  ['severity', 'namespace', 'fixable', 'kev', 'ransomware', 'min-epss'].forEach(id => $(id).addEventListener('change', applyFilters));
  $('reset').addEventListener('click', resetFilters);
  $('empty-reset').addEventListener('click', resetFilters);
  $('page-size').addEventListener('change', () => { state.pageSize = Number($('page-size').value); state.page = 1; render(); });
  function goPage(direction) {
    state.page += direction;
    render();
    $('status').textContent = $('page-description').textContent + '. ' + $('page-number').textContent + '.';
    $('table-scroll').scrollTop = 0;
  }
  $('previous').addEventListener('click', () => goPage(-1));
  $('next').addEventListener('click', () => goPage(1));
  $('export').addEventListener('click', () => {
    // Apply a pending search before exporting, so exported rows match the controls.
    applyFilters();
    if (!$('min-epss').checkValidity() || !state.filtered.length) return;
    const blob = new Blob(['\uFEFF', window.ReportCore.toCSV(state.filtered, state.headers)], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = state.fileName.replace(/\.(csv|zip)$/i, '') + '-filtered.csv';
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    $('status').textContent = 'Exported ' + format.format(state.filtered.length) + ' source rows with all original columns. Red Hat context is not included.';
  });
  ['close-detail', 'detail-done'].forEach(id => $(id).addEventListener('click', () => $('detail-dialog').close()));
  $('fetch-vendor').addEventListener('click', fetchVendor);
  $('detail-dialog').addEventListener('close', () => {
    detailToken++;
    if (lastDetailTrigger && lastDetailTrigger.isConnected) lastDetailTrigger.focus();
  });
  $('detail-dialog').addEventListener('click', event => {
    if (event.target !== $('detail-dialog')) return;
    const bounds = $('detail-dialog').getBoundingClientRect();
    if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) $('detail-dialog').close();
  });
  document.addEventListener('keydown', event => {
    if (event.key === '/' && !event.ctrlKey && !event.metaKey && !event.altKey && !['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName) && !$('detail-dialog').open && state.loaded && !state.busy) {
      event.preventDefault();
      $('search').focus();
    }
  });
  render();
  if (!window.ReportCore) {
    $('error').textContent = 'The report reader could not be loaded. Keep report-core.js beside index.html and reopen this page.';
    $('error').hidden = false;
  }
}());
