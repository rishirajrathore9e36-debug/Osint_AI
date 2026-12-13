(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const when = s => s ? new Date(s).toLocaleString() : '—';

  let selected = null;
  let tab = 'findings';
  let state = null;            // {inv, ev, fx}
  let verify = null;
  let running = false;
  let aiBusy = false;
  let aiJob = false;           // an AI request is in flight (it can be cancelled)
  let extra = {};              // lazily loaded tab data
  let gFilter = 'all', gNode = null, tlFilter = 'all';
  let planBusy = false, lastExec = null, lastSuggest = null;
  const CONTACT = new Set(['website']);      // connectors that send requests to the target's own server
  const LAZY = {graph: 'graph', timeline: 'timeline', plan: 'tasks', audit: 'audit', entities: 'entities'};
  let aiInfo = {enabled: false, model: '', provider: '', leaves_machine: true, reason: '', reachable: null, model_installed: null};

  // ---------------------------------------------------------------- target type selector
  const TYPE_CONFIG = {
    domain: {
      label: 'Domain or website',
      placeholder: 'example.com',
      hint: 'Just the website name, like example.com. Not a person, not an IP address.',
      authLabel: 'I own this domain/asset or have authority to conduct this passive research.',
      notice: 'Domain targets only. No port scanning, exploitation, account access or private-person profiling.',
      icon: '🌐',
    },
    person: {
      label: 'Individual or person name',
      placeholder: 'Jane Doe',
      hint: 'Enter the full name of the individual. Only public data sources will be queried.',
      authLabel: 'I confirm this is a public figure, or I have authority to conduct this passive research on public data only.',
      notice: 'Public data only. Sources: Wikipedia, Wikidata, DuckDuckGo, GitHub, Hacker News, GLEIF, Internet Archive, Crossref, PubMed. No private data or credentialed scraping.',
      icon: '👤',
    },
    product: {
      label: 'Product, company, or project name',
      placeholder: 'Acme Widget',
      hint: 'Enter the product name, company name, or project. Only public registries and search engines are queried.',
      authLabel: 'I have authority to conduct this passive research using public data sources only.',
      notice: 'Public data only. Sources: Wikipedia, Wikidata, DuckDuckGo, GitHub, Hacker News, GLEIF, Internet Archive, Crossref, PyPI, npm.',
      icon: '📦',
    },
  };

  function updateFormForType(type) {
    const cfg = TYPE_CONFIG[type] || TYPE_CONFIG.domain;
    $('targetLabel').textContent = cfg.label;
    $('target').placeholder = cfg.placeholder;
    $('targetHint').textContent = cfg.hint;
    $('authLabel').textContent = cfg.authLabel;
    $('formNotice').textContent = cfg.notice;
  }

  // wire up the radio buttons
  document.addEventListener('change', e => {
    if (e.target.name === 'targetType') {
      document.querySelectorAll('.type-option').forEach(o => o.classList.remove('active'));
      e.target.closest('.type-option')?.classList.add('active');
      updateFormForType(e.target.value);
    }
  });

  async function api(path, opts = {}) {
    const r = await fetch('/api' + path, {headers: {'Content-Type': 'application/json'}, ...opts});
    let d = null;
    try { d = await r.json(); } catch { /* non-JSON error body */ }
    if (r.status === 423 && d && d.locked && !path.startsWith('/vault/')) openVault('unlock');
    if (!r.ok) {
      const det = d && d.detail;
      throw new Error(Array.isArray(det) ? det.map(x => x.msg).join('; ') : (det || `Request failed (${r.status})`));
    }
    return d;
  }

  function download(name, text, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], {type}));
    a.download = name;
    a.click();
    URL.revokeObjectURL(a.href);
  }


  // ---------------------------------------------------------------- guide (for people new to OSINT)
  const TAB_HELP = {
    findings: ['Plain-language findings with redirecting hyperlinks to primary sources. Each one names the saved record it is based on.', 'you want the quick answer: what stands out?'],
    plan: ['Suggested follow-up checks. Nothing runs until you approve it, and you set the limits.', 'you want to dig deeper than the first run.'],
    graph: ['A map of how the target’s names, profiles, organisations, and addresses connect. Click any node for details or double-click to open its link.', 'you want the big picture, or to spot something that does not belong.'],
    timeline: ['Dates in order: registrations, repositories, publications, certificates, and when you collected each record.', 'you want to know how old something is or what happened when.'],
    evidence: ['The raw saved records, quick links, and a fingerprint (hash) with its source.', 'you want to check a finding against the original.'],
    runs: ['A log of every collection attempt, including sources that failed and why.', 'a result looks incomplete.'],
    ai: ['Optional. A model summarises the evidence; every claim must cite a record. Always unverified. Use the bottom-right AI Assistant for live Q&A.', 'you want a written summary or ideas for next checks.'],
    entities: ['Organisations and third-party domains linked to your target. You confirm or reject each one. Never people.', 'you want to list outside organisations and domains.'],
    audit: ['A diary of what was done and approved. It records actions, never evidence content.', 'you need to show what was done and who agreed.']
  };
  const TAB_NAMES = {findings: 'Observations', plan: 'Plan', graph: 'Graph', timeline: 'Timeline', evidence: 'Evidence', runs: 'Runs', ai: 'AI', entities: 'Entities', audit: 'Audit'};
  const LABELS = [
    ['verified', 'Verified', 'Seen directly in a public record.'],
    ['corroborated', 'Corroborated', 'Two different sources agree.'],
    ['unverified', 'Unverified', 'One indirect source says so. Not confirmed.'],
    ['contradicted', 'Contradicted', 'Sources disagree. Both versions are shown.'],
    ['hypothesis', 'Hypothesis', 'A guess worth checking, e.g. two sites sharing an address.']
  ];
  let tipsOn = true;
  try { tipsOn = localStorage.getItem('aiosint.tips') !== 'off'; } catch { /* storage unavailable: keep tips on */ }

  function guideHTML() {
    const steps = [
      ['Pick a target', 'Use the Quick investigation bar for an individual or product, or choose Domain / Individual / Product in the form on the left.'],
      ['Run public-source collection', 'It queries public sources (DNS/RDAP/CT/Archive for domains; Wikipedia, Wikidata, Social Media, GitHub, Hacker News, GLEIF, Crossref, PubMed, PyPI & npm for individuals/products).'],
      ['Read Observations & Graph', 'Start on Observations for plain-language findings and redirecting hyperlinks. Open Graph or Timeline for the bigger picture.'],
      ['Ask AI Assistant & export', 'Use the 💬 AI Assistant button anytime for help, verify integrity, or download JSON/Markdown/PDF reports and encrypted backups.']
    ];
    return '<div class="guide">' +
      '<h2 class="gtitle">Welcome. Here is how this works.</h2>' +
      '<p class="glead">This tool collects <b>public records</b> about domains, individuals, or products, lines them up, and explains them in plain language with direct source hyperlinks. It only <b>reads</b> public sources; it never scans, logs in, or bypasses gates. Everything is stored on this computer.</p>' +
      '<div class="actions"><button data-action="focusForm">Create your first investigation</button></div>' +
      '<h3 class="sub">Three words you will see</h3><div class="gcards">' +
      '<div class="gcard"><b>OSINT</b><p>Open-source intelligence: learning from information that is already public, like registries and public profiles.</p></div>' +
      '<div class="gcard"><b>Passive</b><p>Only reading records other people publish. Looking, never touching.</p></div>' +
      '<div class="gcard"><b>Evidence</b><p>Every finding points to a saved record with a fingerprint, so changes can be detected.</p></div></div>' +
      '<h3 class="sub">Four steps</h3><ol class="gsteps">' + steps.map(s => `<li><b>${esc(s[0])}</b><p>${esc(s[1])}</p></li>`).join('') + '</ol>' +
      '<h3 class="sub">What is what</h3><div class="gtabs">' + Object.keys(TAB_NAMES).map(k =>
        `<details><summary>${esc(TAB_NAMES[k])}</summary><p>${esc(TAB_HELP[k][0])}</p><p class="ref">Look here when ${esc(TAB_HELP[k][1])}</p></details>`).join('') + '</div>' +
      '<h3 class="sub">How sure is it? Five labels</h3><div class="gcards">' + LABELS.map(l =>
        `<div class="gcard"><span class="gl gl-${l[0]}">${esc(l[1])}</span><p>${esc(l[2])}</p></div>`).join('') + '</div>' +
      '<h3 class="sub">Good to know</h3><ul class="glist"><li>Findings are leads, not proof: check the cited record and external hyperlinks.</li>' +
      '<li>A shared name or address does not prove the same owner or identity.</li><li>Public records can be old or incomplete; if a source fails, the tool says so.</li>' +
      '<li>Only research assets or public data you are authorised to review.</li><li>No port scanning, no exploitation, no private-account scraping.</li></ul></div>';
  }
  function showGuide() {
    selected = null; state = null; extra = {}; verify = null;
    $('detail').innerHTML = guideHTML();
    if (typeof updateChatContext === 'function') updateChatContext();
    return loadList();
  }
  function tabIntro() {
    const h = TAB_HELP[tab];
    if (!h) return '';
    return tipsOn
      ? `<div class="tabintro"><p><b>What is this?</b> ${esc(h[0])} <span class="muted">Look here when ${esc(h[1])}</span></p><button class="linkbtn" data-action="tips">Hide tips</button></div>`
      : '<div class="tabintro off"><button class="linkbtn" data-action="tips">Show tips</button></div>';
  }

  // ---------------------------------------------------------------- list
  async function loadList() {
    const rows = await api('/investigations');
    $('investigations').innerHTML = rows.length ? rows.map(x =>
      `<div class="item ${selected === x.id ? 'active' : ''}" role="button" tabindex="0" data-id="${x.id}">` +
      `<strong>${esc(x.title)}${x.target_type && x.target_type !== 'domain' ? ` <span class="type-pill ${esc(x.target_type)}">${esc(x.target_type)}</span>` : ''}</strong><small>${esc(x.target)} · ${x.evidence_count} evidence records</small></div>`).join('')
      : '<div class="empty tight">No investigations yet.</div>';
  }

  async function select(id, keepTab = false) {
    selected = id;
    if (!keepTab) { tab = 'findings'; verify = null; }
    const [inv, ev, fx, analyses, contra] = await Promise.all([
      api(`/investigations/${id}`), api(`/investigations/${id}/evidence`), api(`/investigations/${id}/findings`),
      api(`/investigations/${id}/analyses`), api(`/investigations/${id}/contradictions`)]);
    state = {inv, ev, fx, analyses, contra};
    extra = {};
    if (!keepTab) { gNode = null; lastExec = null; }
    await ensure(tab);
    await loadList();
    renderDetail();
    if (typeof updateChatContext === 'function') updateChatContext();
  }

  async function refreshAi() { try { aiInfo = await api('/ai/status'); } catch { /* keep last known */ } }

  async function ensure(t) {
    if (t === 'ai' || t === 'plan') await refreshAi();
    if (LAZY[t] && !extra[t]) extra[t] = await api(`/investigations/${selected}/${LAZY[t]}`);
  }

  // ---------------------------------------------------------------- detail
  function findingsHTML() {
    const {findings, subdomains} = state.fx;
    if (!findings.length && !state.contra.length) return '<div class="empty">No observations yet. Run passive research to collect records.</div>';
    const contra = state.contra.length ? '<p class="sub">Contradictions between sources</p>' + state.contra.map(c =>
      `<div class="finding notice"><span class="dot"></span><strong>${esc(c.title)}</strong>` +
      c.versions.map(v => `<p>${esc(v.claim)} <span class="chip">#${v.evidence_id}</span> <span class="ref">${esc(v.source)}</span></p>`).join('') +
      (c.note ? `<p class="ref">${esc(c.note)}</p>` : '') + '</div>').join('') + '<p class="sub">Observations</p>' : '';
    const safeUrl = u => (typeof u === 'string' && /^https?:\/\//i.test(u)) ? u : '';
    const linkRow = lks => {
      const valid = (lks || []).filter(l => safeUrl(l && l.url));
      return valid.length
        ? `<div class="flinks">${valid.map(l => `<a class="extlink" href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)} ↗</a>`).join('')}</div>`
        : '';
    };
    const rows = contra + findings.map(f =>
      `<div class="finding ${esc(f.level)}"><span class="dot"></span><strong>${esc(f.title)}</strong>` +
      (f.detail ? `<p>${esc(f.detail)}</p>` : '') +
      linkRow(f.links) +
      `<p class="ref">${esc(f.source)} · <button class="linkbtn" data-jump-ev="${f.evidence_id}">evidence #${f.evidence_id}</button></p></div>`).join('');
    const subs = subdomains.length
      ? `<details><summary>${subdomains.length} subdomain names seen in certificates</summary><pre>${esc(subdomains.join('\n'))}</pre></details>` : '';
    return rows + subs +
      '<p class="notice">Observations are rule-based readings of the stored evidence, not conclusions about ownership or intent.</p>';
  }

  function evidenceLinks(x) {
    const d = x.data || {}, out = [];
    const push = (label, url) => {
      if (typeof url === 'string' && /^https?:\/\//i.test(url) && !out.some(o => o.url === url)) {
        out.push({label, url});
      }
    };
    (d.matches || []).slice(0, 6).forEach(m => push(`${m.platform || 'Match'}: ${(m.title || '').slice(0, 28)}`, m.url));
    (d.platforms || []).slice(0, 16).forEach(p => push(`Search ${p.platform}`, p.search_url));
    (d.articles || []).slice(0, 4).forEach(a => push(a.title || a.pmid || 'Article', a.url));
    (d.results || []).slice(0, 5).forEach(r => push(r.domain || r.title || 'Link', r.url));
    (d.users || []).slice(0, 3).forEach(u => push(`@${u.login}`, u.url));
    (d.repos || []).slice(0, 3).forEach(r => push(r.name, r.url));
    (d.stories || []).slice(0, 4).forEach(s => push(`HN: ${(s.title || '').slice(0, 28)}`, s.hn_url || s.url));
    (d.entities || []).slice(0, 4).forEach(e => push(e.legal_name || e.label || 'Entity', e.url));
    (d.packages || []).slice(0, 4).forEach(p => push(p.name, p.url));
    (d.works || []).slice(0, 4).forEach(w => push((w.title || 'Work').slice(0, 28), w.url));
    (d.items || []).slice(0, 4).forEach(it => push((it.title || 'Item').slice(0, 28), it.url));
    if (d.package_url) push(d.name || 'PyPI', d.package_url);
    if (!out.length) return '';
    return `<div class="flinks">${out.map(l => `<a class="extlink" href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)} ↗</a>`).join('')}</div>`;
  }

  function evidenceHTML() {
    const ev = state.ev;
    return ev.length ? ev.map(x =>
      `<div class="evidence" id="ev-${x.id}"><div class="evidence-head"><strong>#${x.id} ${esc(x.connector)}</strong><span class="muted">${esc(x.status)}</span></div>` +
      `<p>${esc(x.subject)} · observed ${when(x.observed_at)}</p>` +
      (x.source_url ? `<p><a href="${esc(x.source_url)}" target="_blank" rel="noopener noreferrer">Open source ↗</a></p>` : '') +
      evidenceLinks(x) +
      `<div class="hash">SHA-256: ${esc(x.sha256)}</div>` +
      `<details><summary>View collected data</summary><pre>${esc(JSON.stringify(x.data, null, 2))}</pre></details></div>`).join('')
      : '<div class="empty">No evidence yet. Run passive research to collect records.</div>';
  }

  function runsHTML() {
    const runs = state.inv.runs;
    return runs.length ? runs.map(x =>
      `<div class="evidence"><strong>${esc(x.connector)}</strong> · ${esc(x.status)}` +
      `<p>${esc(x.message || 'Completed')} · ${when(x.finished_at)}</p></div>`).join('')
      : '<div class="empty">No connector runs yet.</div>';
  }

  const PROVIDER_NAME = {anthropic: 'the Anthropic API', ollama: 'Ollama', 'openai-compatible': 'a local OpenAI-compatible server'};
  // Where does the evidence go? Consent is only asked for when it leaves this computer.
  function aiGate(idSuffix, purpose) {
    if (!aiInfo.enabled) {
      return `<p class="notice">AI is off. ${esc(aiInfo.reason || 'Not configured.')} See the README for the options (Anthropic API, or a local model through Ollama so evidence never leaves this computer).</p>`;
    }
    if (aiInfo.leaves_machine) {
      return `<label class="check"><input id="aiConsent${idSuffix}" type="checkbox"><span>I agree that the evidence stored for this investigation is sent to ${esc(PROVIDER_NAME[aiInfo.provider] || aiInfo.provider)} (${esc(aiInfo.model)}) ${purpose}.</span></label>`;
    }
    let health = '';
    if (aiInfo.reachable === false) health = `<div class="banner bad">Cannot reach the local model server. ${aiInfo.provider === 'ollama' ? 'Start it with <code>ollama serve</code>.' : 'Check that it is running.'}</div>`;
    else if (aiInfo.model_installed === false) health = `<div class="banner warn">Model <code>${esc(aiInfo.model)}</code> was not found on the server.${aiInfo.provider === 'ollama' ? ` Install it with <code>ollama pull ${esc(aiInfo.model)}</code>.` : ''}</div>`;
    return health + `<p class="notice">Runs on this computer with <b>${esc(aiInfo.provider)}:${esc(aiInfo.model)}</b>. Evidence is not sent to any external service. Local models are usually less reliable than large cloud models, so check the cited records.</p>`;
  }

  function aiHTML() {
    const head = '<div class="banner warn">AI-generated and unverified. Each claim cites evidence ids, but the model can still be wrong: check the cited records.</div>';
    const form = aiGate('', 'for this analysis') +
      (aiInfo.enabled ? `<button data-action="analyse" ${aiBusy ? 'disabled' : ''}>${aiBusy ? 'Analysing… (local models can take minutes)' : '✦ Analyse evidence'}</button>` : '') + (aiJob ? '<button class="secondary" data-action="aiCancel">✕ Cancel AI request</button>' : '');
    const list = state.analyses.map(x => {
      const a = x.analysis;
      return `<div class="analysis"><p class="ref">${esc(x.model)} · ${when(x.created_at)}${x.stale ? ' · <b class="stale">stale: evidence changed since</b>' : ''}</p>` +
        `<p class="lead">${esc(a.summary)}</p>` +
        a.claims.map(c => `<div class="finding"><span class="dot"></span><strong>${esc(c.text)}</strong>` +
          `<p class="ref">${esc(c.confidence)} confidence · ${c.evidence_ids.map(i => `<button class="linkbtn chip" data-jump-ev="${i}">#${i}</button>`).join(' ')}</p></div>`).join('') +
        (a.gaps.length ? `<p class="sub">Gaps</p><ul>${a.gaps.map(g => `<li>${esc(g)}</li>`).join('')}</ul>` : '') +
        (a.next_steps.length ? `<p class="sub">Suggested passive next steps</p><ul>${a.next_steps.map(g => `<li>${esc(g)}</li>`).join('')}</ul>` : '') +
        (a.dropped_claims ? `<p class="ref">${a.dropped_claims} claim(s) discarded for citing no valid evidence.</p>` : '') + '</div>';
    }).join('');
    return head + form + (list ? '<hr>' + list : '');
  }

  // ---------------------------------------------------------------- graph
  const STATUS_HELP = {verified: 'direct observation', corroborated: 'two connectors agree', unverified: 'single indirect source',
                       contradicted: 'sources disagree', hypothesis: 'needs investigation'};
  const RING = {domain: 150, person: 150, product: 150, host: 225, organisation: 225, source: 245, ip: 290};
  function graphHTML() {
    const g = extra.graph;
    if (!g.edges.length && g.nodes.length <= 1) return '<div class="empty">No relationships yet. Run passive research first.</div>';
    const nv = Object.fromEntries(g.nodes.map(n => [n.key, n]));
    const edges = g.edges.filter(e => gFilter === 'all' || e.status === gFilter);
    const root = g.root_key || `domain:${g.target}`;
    const keep = new Set([root]);
    edges.forEach(e => { keep.add(e.source); keep.add(e.target); });
    const MAXN = 80;
    const shown = [...keep].filter(k => k !== root).sort((a, b) => (nv[a].type + nv[a].value).localeCompare(nv[b].type + nv[b].value)).slice(0, MAXN);
    const pos = {[root]: [380, 320]};
    shown.forEach((k, i) => {
      const a = (i / Math.max(1, shown.length)) * Math.PI * 2 - Math.PI / 2, r = RING[nv[k].type] || 250;
      pos[k] = [380 + Math.cos(a) * r * 1.2, 320 + Math.sin(a) * r * 0.95];
    });
    const drawn = edges.filter(e => pos[e.source] && pos[e.target]);
    const lines = drawn.map(e => `<line class="edge st-${esc(e.status)}" x1="${pos[e.source][0].toFixed(1)}" y1="${pos[e.source][1].toFixed(1)}" x2="${pos[e.target][0].toFixed(1)}" y2="${pos[e.target][1].toFixed(1)}"/>`).join('');
    const dots = Object.keys(pos).map(k => {
      const n = nv[k], [x, y] = pos[k], lab = n.value.length > 24 ? n.value.slice(0, 23) + '…' : n.value;
      const hasUrl = n.url && /^https?:\/\//i.test(n.url);
      return `<g class="gn ${gNode === k ? 'sel' : ''}" data-node="${esc(k)}"${hasUrl ? ` data-url="${esc(n.url)}"` : ''} tabindex="0" role="button" aria-label="${esc(n.type + ' ' + n.value)}">` +
        `<circle class="hit" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="16"/>` +
        `<circle class="node t-${esc(n.type)} ${n.type !== 'domain' || n.in_scope ? '' : 'out'} ${n.analyst_confirmed ? 'conf' : ''}" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${k === root ? 11 : 7}"/>` +
        `<text x="${x.toFixed(1)}" y="${(y - 12).toFixed(1)}" text-anchor="middle">${esc(lab)}</text></g>`;
    }).join('');
    const chips = ['all', ...Object.keys(STATUS_HELP)].map(s =>
      `<button class="tab ${gFilter === s ? 'active' : ''}" data-gfilter="${s}">${s}${s !== 'all' ? ` (${g.counts[s] || 0})` : ''}</button>`).join('');
    const legend = Object.entries(STATUS_HELP).map(([k, v]) => `<span class="lg"><i class="sw st-${k}"></i>${k}: ${v}</span>`).join('') +
      (g.nodes.some(n => n.analyst_confirmed) ? '<span class="lg"><i class="sw conf"></i>thick ring: an entity you confirmed on the Entities tab</span>' : '');
    let side = '<p class="ref">Select a node to see its relationships, evidence, and external link (double-click a node to open its link).</p>';
    if (gNode && nv[gNode]) {
      const rel = g.edges.filter(e => e.source === gNode || e.target === gNode);
      const safeNodeUrl = nv[gNode].url && /^https?:\/\//i.test(nv[gNode].url) ? nv[gNode].url : '';
      side = `<p><strong>${esc(nv[gNode].type)}: ${esc(nv[gNode].value)}</strong>${nv[gNode].type !== 'domain' || nv[gNode].in_scope ? '' : ' <span class="chip out">outside scope</span>'}${nv[gNode].analyst_confirmed ? ' <span class="chip">✓ confirmed by you</span>' : ''}` +
        (safeNodeUrl ? ` <a class="extlink" href="${esc(safeNodeUrl)}" target="_blank" rel="noopener noreferrer">Open ${esc(nv[gNode].value.slice(0, 32))} ↗</a>` : '') +
        `</p>` +
        (rel.map(e => {
          const tgt = nv[e.target], tUrl = tgt && tgt.url && /^https?:\/\//i.test(tgt.url) ? tgt.url : '';
          return `<div class="finding"><span class="dot st-${esc(e.status)}"></span><strong>${esc(nv[e.source].value)} ${esc(e.type.replace(/_/g, ' '))} ` +
            (tUrl ? `<a href="${esc(tUrl)}" target="_blank" rel="noopener noreferrer">${esc(tgt.value)} ↗</a>` : esc(tgt.value)) +
            `</strong><p class="ref">${esc(e.status)} · ${esc(e.basis)} · ${e.evidence_ids.map(i => `<span class="chip">#${i}</span>`).join(' ')}</p>` +
            (e.note ? `<p class="ref">${esc(e.note)}</p>` : '') + '</div>';
        }).join('') || '<p class="ref">No relationships.</p>');
    }
    const nodeLinks = g.nodes.filter(n => n.url && /^https?:\/\//i.test(n.url) && n.key !== root).slice(0, 24);
    const linksBar = nodeLinks.length
      ? `<details><summary>External links in graph (${nodeLinks.length})</summary><div class="flinks">${nodeLinks.map(n => `<a class="extlink" href="${esc(n.url)}" target="_blank" rel="noopener noreferrer">${esc(n.value.slice(0, 32))} ↗</a>`).join('')}</div></details>`
      : '';
    return `<div class="tabs">${chips}</div>` +
      `<svg class="graph" viewBox="0 0 760 640" role="group" aria-label="Relationship graph for ${esc(g.target)}">${lines}${dots}</svg>` +
      `<div class="legend">${legend}</div>` +
      (keep.size - 1 > MAXN ? `<p class="notice">Showing ${MAXN} of ${keep.size - 1} entities; use the status filters or the list below.</p>` : '') +
      `<div class="sidebox">${side}</div>` +
      linksBar +
      `<p class="sub">All relationships (${edges.length})</p>` +
      edges.slice(0, 200).map(e => {
        const src = nv[e.source], tgt = nv[e.target];
        if (!src || !tgt) return '';
        const sUrl = src.url && /^https?:\/\//i.test(src.url) ? src.url : '';
        const tUrl = tgt.url && /^https?:\/\//i.test(tgt.url) ? tgt.url : '';
        return `<div class="finding"><span class="dot st-${esc(e.status)}"></span><strong>` +
          (sUrl ? `<a href="${esc(sUrl)}" target="_blank" rel="noopener noreferrer">${esc(src.value)}</a>` : esc(src.value)) +
          ` ${esc(e.type.replace(/_/g, ' '))} ` +
          (tUrl ? `<a href="${esc(tUrl)}" target="_blank" rel="noopener noreferrer">${esc(tgt.value)} ↗</a>` : esc(tgt.value)) +
          `</strong><p class="ref">${esc(e.status)} · ${esc(e.basis)} · ${e.evidence_ids.slice(0, 6).map(i => `#${i}`).join(', ')}</p></div>`;
      }).join('') +
      '<p class="notice">Statuses describe the evidence, not certainty about ownership. Shared infrastructure is only ever a hypothesis.</p>';
  }

  // ---------------------------------------------------------------- timeline
  function timelineHTML() {
    const all = extra.timeline;
    if (!all.length) return '<div class="empty">No dated events yet.</div>';
    const cats = ['all', ...new Set(all.map(t => t.category))];
    const rows = all.filter(t => tlFilter === 'all' || t.category === tlFilter).slice(0, 200);
    return `<div class="tabs">${cats.map(c => `<button class="tab ${tlFilter === c ? 'active' : ''}" data-tlfilter="${esc(c)}">${esc(c)}</button>`).join('')}</div>` +
      rows.map(t => `<div class="evidence"><div class="evidence-head"><strong>${esc(t.date.slice(0, 10))} · ${esc(t.title)}</strong><span class="muted">${esc(t.category)}</span></div>` +
        `<p>${esc(t.entity)} · evidence <span class="chip">#${t.evidence_id}</span> ${esc(t.source)}` +
        (t.url && /^https?:\/\//i.test(t.url) ? ` · <a href="${esc(t.url)}" target="_blank" rel="noopener noreferrer">Open ↗</a>` : '') + `</p></div>`).join('');
  }

  // ---------------------------------------------------------------- plan / recursive engine
  function planHTML() {
    const {tasks, defaults, caps} = extra.plan;
    const by = s => tasks.filter(t => t.status === s).length;
    const sumry = ['proposed', 'approved', 'done', 'failed', 'rejected'].map(s => `${by(s)} ${s}`).join(' · ');
    const pill = t => `<span class="pill ${t.status === 'done' ? '' : t.status === 'failed' || t.status === 'rejected' ? 'failed' : t.status === 'approved' || t.status === 'running' ? 'partial' : 'created'}">${esc(t.status)}</span>`;
    const rows = tasks.map(t =>
      `<div class="evidence"><div class="evidence-head"><strong>${esc(t.connector)} · ${esc(t.subject)}${t.origin === 'ai' ? ' <span class="chip">AI-suggested</span>' : ''}${CONTACT.has(t.connector) ? ' <span class="chip out">contacts target</span>' : ''}</strong>${pill(t)}</div>` +
      `<p>depth ${t.depth} · ${t.in_scope ? 'in scope' : '<b class="stale">OUTSIDE SCOPE: needs explicit approval</b>'} · ${esc(t.reason)}</p>` +
      (t.message ? `<p class="ref">${esc(t.message)}</p>` : '') +
      (t.status === 'proposed' || t.status === 'rejected' || t.status === 'approved' ?
        `<div class="actions">${t.status !== 'approved' ? `<button class="secondary small" data-tid="${t.id}" data-tact="approve" ${planBusy ? 'disabled' : ''}>${!t.in_scope ? 'Approve scope expansion' : CONTACT.has(t.connector) ? 'Approve (contacts target)' : 'Approve'}</button>` : ''}` +
        `${t.status !== 'rejected' ? `<button class="secondary small" data-tid="${t.id}" data-tact="reject" ${planBusy ? 'disabled' : ''}>Reject</button>` : ''}</div>` : '') + '</div>').join('');
    const res = lastExec ? `<div class="banner ${lastExec.executed ? '' : 'warn'}">Last execution: ${lastExec.executed} task(s) run (${lastExec.succeeded} ok). Stopped because: ${esc(lastExec.stopped_because)}.</div>` : '';
    return `<p class="notice">Scope: ${esc(extra.plan.scope || 'the target domain and its subdomains')}. Nothing runs until approved. Anything outside scope is never auto-approved. The engine only calls built-in connectors on validated targets.</p>` +
      `<div class="limits"><div class="field"><label for="limDepth">Max depth (cap ${caps.max_depth})</label><input id="limDepth" type="number" min="1" max="${caps.max_depth}" value="${defaults.max_depth}"></div>` +
      `<div class="field"><label for="limTasks">Max tasks (cap ${caps.max_tasks})</label><input id="limTasks" type="number" min="1" max="${caps.max_tasks}" value="${defaults.max_tasks}"></div>` +
      `<div class="field"><label for="limSecs">Max seconds (cap ${caps.max_seconds})</label><input id="limSecs" type="number" min="1" max="${caps.max_seconds}" value="${defaults.max_seconds}"></div></div>` +
      `<label class="check"><input id="autoScope" type="checkbox"><span>Autopilot: automatically approve follow-up tasks that are <b>inside scope</b>, within the limits above. It never approves AI-suggested tasks or tasks that contact the target's own server.</span></label>` +
      `<div class="actions"><button class="secondary" data-action="plan" ${planBusy ? 'disabled' : ''}>Propose plan</button>` +
      `<button class="secondary" data-action="approveScope" ${planBusy ? 'disabled' : ''}>Approve all in-scope (${by('proposed') ? tasks.filter(t => t.status === 'proposed' && t.in_scope).length : 0})</button>` +
      `<button data-action="execute" ${planBusy ? 'disabled' : ''}>${planBusy ? 'Running…' : '▶ Run approved tasks'}</button></div>` +
      (aiInfo.enabled ? aiGate('Plan', 'so it can suggest next tasks') + '<p class="ref">Suggestions must be grounded in the evidence and still need your approval one by one.</p>' +
        `<button class="secondary" data-action="aiSuggest" ${planBusy ? 'disabled' : ''}>✦ Ask AI to suggest tasks</button>` : '') + (aiJob ? '<button class="secondary" data-action="aiCancel">✕ Cancel AI request</button>' : '') +
      (lastSuggest ? `<div class="banner ${lastSuggest.added ? '' : 'warn'}">AI suggested ${lastSuggest.added} new task(s); ${lastSuggest.discarded} discarded (not grounded in the evidence, duplicate, or invalid).</div>` : '') +
      `<p class="ref plansum">${esc(sumry)}</p>${res}` +
      (rows || '<div class="empty tight">No tasks yet. Choose “Propose plan”.</div>');
  }

  function entitiesHTML() {
    const list = (extra.entities && extra.entities.entities) || [];
    const by = s => list.filter(x => x.status === s);
    const card = x => `<div class="evidence"><div class="evidence-head"><strong>${esc(x.value)} <span class="chip">${esc(x.kind)}</span></strong>` +
      `<span class="pill ${x.status === 'confirmed' ? '' : x.status === 'rejected' ? 'failed' : 'partial'}">${esc(x.status)}</span></div>` +
      x.sources.map(s => `<p class="ref">${esc(s.basis)} · <button class="linkbtn" data-jump-ev="${s.evidence_id}">evidence #${s.evidence_id}</button></p>`).join('') +
      `<div class="actions">${x.status !== 'confirmed' ? `<button class="secondary small" data-eid="${x.id}" data-eact="confirm">Confirm</button>` : ''}` +
      `${x.status !== 'rejected' ? `<button class="secondary small" data-eid="${x.id}" data-eact="reject">Reject</button>` : ''}` +
      `${x.status !== 'proposed' ? `<button class="secondary small" data-eid="${x.id}" data-eact="reset">Undo</button>` : ''}</div></div>`;
    const section = (title, rows, empty) => `<h3 class="sub">${title} (${rows.length})</h3>` + (rows.length ? rows.map(card).join('') : `<div class="empty tight">${empty}</div>`);
    return '<div class="banner warn">Candidates only. These are organisations and third-party domains read from fields the connectors already collected. ' +
      'They are not people, and nothing here counts, or appears in a report, until you confirm it. A name appearing in a record is not proof of a relationship: check the cited evidence.</div>' +
      `<div class="actions"><button data-action="extract">Find candidates in collected evidence</button></div>` +
      section('Awaiting review', by('proposed'), 'No candidates yet. Run research, then choose “Find candidates”.') +
      section('Confirmed', by('confirmed'), 'Nothing confirmed yet.') +
      section('Rejected', by('rejected'), 'None.') +
      '<p class="notice">Mailbox addresses and security.txt contacts are never read or stored; only the domain part of report addresses is used. Rejected candidates are not proposed again.</p>';
  }
  function auditHTML() {
    const a = extra.audit;
    return (a.length ? a.map(x => `<div class="evidence"><div class="evidence-head"><strong>${esc(x.action)}</strong><span class="muted">${when(x.ts)}</span></div><p>${esc(x.detail || '')}</p></div>`).join('')
      : '<div class="empty">No audit entries.</div>') + '<p class="notice">The audit log records actions and approvals only (never evidence content) and is kept even if an investigation is deleted.</p>';
  }

  function verifyHTML() {
    if (!verify) return '';
    const legacy = verify.legacy_unchained ? ` ${verify.legacy_unchained} record(s) from v0.1 have a payload hash only (no chain).` : '';
    return verify.ok
      ? `<div class="banner">✓ Integrity check passed: ${verify.checked} records, hashes and chain intact.${esc(legacy)}</div>`
      : `<div class="banner bad">✗ Integrity problems: ${verify.problems.map(p => `#${p.evidence_id} ${esc(p.problem)}`).join('; ')}</div>`;
  }

  function renderDetail() {
    const {inv, ev} = state;
    const ttype = inv.target_type || 'domain';
    const ttypeLabel = ttype === 'person' ? '👤 Person' : ttype === 'product' ? '📦 Product' : '🌐 Domain';
    const runLabel = ttype === 'domain' ? 'Run passive research' : `Run public data investigation`;
    const t = (k, label) => `<button class="tab ${tab === k ? 'active' : ''}" data-tab="${k}"${tab === k ? ' aria-current="page"' : ''}>${label}</button>`;
    $('detail').innerHTML =
      `<div class="detailhead"><div><h2>${esc(inv.title)}${ttype !== 'domain' ? ` <span class="type-pill ${esc(ttype)}">${esc(ttype)}</span>` : ''}</h2><p>${esc(inv.target)} · ${ttypeLabel} · Created ${when(inv.created_at)}</p>` +
      `<p class="muted">${esc(inv.purpose)}</p></div><span class="pill ${esc(inv.status)}">${esc(inv.status)}</span></div>` +
      `<div class="cards"><div class="stat"><b>${ev.filter(e => e.status !== 'failed').length}</b><span>Evidence records</span></div>` +
      `<div class="stat"><b>${inv.runs.length}</b><span>Connector runs</span></div>` +
      `<div class="stat"><b>${inv.runs.filter(r => r.status === 'failed').length}</b><span>Failed runs</span></div></div>` +
      `<div class="actions"><button id="runBtn" data-action="run">${running ? 'Research running…' : '▶ ' + runLabel}</button>` +
      `<button class="secondary" data-action="verify">✓ Verify integrity</button>` +
      `<button class="secondary" data-action="json">↓ JSON report</button>` +
      `<button class="secondary" data-action="md">↓ Markdown report</button>` +
      `<button class="secondary" data-action="pdf">↓ PDF report</button>` +
      `<button class="secondary" data-action="print">⎙ Print view</button>` +
      `<button class="secondary" data-action="delete">Delete</button></div>` +
      `<div class="tabs">${t('findings', 'Observations')}${t('plan', 'Plan')}${t('graph', 'Graph')}${t('timeline', 'Timeline')}${t('evidence', `Evidence (${ev.length})`)}${t('runs', 'Runs')}${t('ai', '✦ AI')}${t('entities', 'Entities')}${t('audit', 'Audit')}</div>` +
      verifyHTML() + tabIntro() +
      `<div>${({findings: findingsHTML, plan: planHTML, graph: graphHTML, timeline: timelineHTML, evidence: evidenceHTML, runs: runsHTML, ai: aiHTML, entities: entitiesHTML, audit: auditHTML}[tab] || findingsHTML)()}</div>`;
    if (running) $('runBtn').disabled = true;
  }

  // ---------------------------------------------------------------- actions
  async function runNow(id) {
    running = true; renderDetail();
    try {
      const res = await api(`/investigations/${id}/run`, {method: 'POST'});
      const bad = res.results.filter(r => r.status === 'failed');
      if (bad.length) $('message').textContent = 'Some connectors failed: ' + bad.map(b => `${b.connector} (${b.message})`).join('; ');
      else $('message').textContent = '';
    } catch (e) { $('message').textContent = e.message; }
    finally { running = false; }
    verify = null;
    await select(id, true);
  }

  async function analyseNow() {
    const consented = !aiInfo.leaves_machine || ($('aiConsent') && $('aiConsent').checked);
    if (!consented) throw new Error('Tick the consent box first: evidence is sent to a third-party API.');
    aiBusy = true; aiJob = true; renderDetail();
    try {
      await api(`/investigations/${selected}/analyse`, {method: 'POST', body: JSON.stringify({confirm_send: consented})});
      $('message').textContent = '';
    } finally { aiBusy = false; aiJob = false; }
    await select(selected, true);
  }

  async function planAction(fn) {
    planBusy = true; renderDetail();
    try { await fn(); $('message').textContent = ''; } finally { planBusy = false; }
    await select(selected, true);
  }

  const actions = {
    plan: () => planAction(() => api(`/investigations/${selected}/plan`, {method: 'POST'})).catch(e => { planBusy = false; renderDetail(); throw e; }),
    aiSuggest: () => {
      const consented = !aiInfo.leaves_machine || ($('aiConsentPlan') && $('aiConsentPlan').checked);
      if (!consented) throw new Error('Tick the consent box first: evidence is sent to a third-party API.');
      aiJob = true;
      return planAction(async () => { lastSuggest = await api(`/investigations/${selected}/ai/suggest-tasks`, {method: 'POST', body: JSON.stringify({confirm_send: consented})}); })
        .catch(e => { planBusy = false; throw e; })
        .finally(() => { aiJob = false; renderDetail(); });
    },
    print: () => { window.open(`/api/investigations/${selected}/report.html`, '_blank', 'noopener'); },
    approveScope: () => planAction(() => api(`/investigations/${selected}/tasks/approve-in-scope`, {method: 'POST'})),
    execute: () => {
      const num = id => { const v = parseInt($(id).value, 10); return Number.isFinite(v) ? v : null; };
      const body = {max_depth: num('limDepth'), max_tasks: num('limTasks'), max_seconds: num('limSecs'), auto_approve_in_scope: $('autoScope').checked};
      return planAction(async () => { lastExec = await api(`/investigations/${selected}/execute`, {method: 'POST', body: JSON.stringify(body)}); })
        .catch(e => { planBusy = false; renderDetail(); throw e; });
    },
    aiCancel: async () => { $('message').textContent = ''; await api(`/investigations/${selected}/ai/cancel`, {method: 'POST'}); },
    analyse: () => analyseNow().catch(e => { aiBusy = false; renderDetail(); throw e; }),
    restore: () => { $('restoreFile').click(); },
    lock: () => openVault('lock'),
    encbackup: () => openVault('backup'),
    extract: async () => {
      const r = await api(`/investigations/${selected}/entities/extract`, {method: 'POST'});
      extra.entities = await api(`/investigations/${selected}/entities`);
      $('message').textContent = '';
      $('notice').textContent = r.added ? `${r.added} new candidate(s) added for review.` : 'No new candidates found.';
      renderDetail();
    },
    guide: () => showGuide(),
    focusForm: () => { $('title').focus(); $('title').scrollIntoView({block: 'center'}); },
    tips: () => { tipsOn = !tipsOn; try { localStorage.setItem('aiosint.tips', tipsOn ? 'on' : 'off'); } catch { /* ignore */ } renderDetail(); },
    refresh: () => loadList().then(() => selected && select(selected, true)),
    run: () => runNow(selected),
    verify: async () => { verify = await api(`/investigations/${selected}/verify`); renderDetail(); },
    json: async () => download(`ai-osint-report-${selected}.json`, JSON.stringify(await api(`/investigations/${selected}/report`), null, 2), 'application/json'),
    md: async () => {
      const r = await fetch(`/api/investigations/${selected}/report.md`);
      if (!r.ok) throw new Error('Report failed');
      download(`ai-osint-report-${selected}.md`, await r.text(), 'text/markdown');
    },
    pdf: async () => {
      const r = await fetch(`/api/investigations/${selected}/report.pdf`);
      if (!r.ok) { let m = 'PDF export failed'; try { m = (await r.json()).detail || m; } catch { /* not json */ } throw new Error(m); }
      download(`ai-osint-report-${selected}.pdf`, await r.blob(), 'application/pdf');
    },
    delete: async () => {
      if (!confirm('Delete this investigation and its local evidence? This cannot be undone.')) return;
      await api(`/investigations/${selected}`, {method: 'DELETE'});
      await showGuide();
    },
  };

  const guarded = fn => (...a) => Promise.resolve().then(() => fn(...a)).catch(e => { $('message').textContent = e.message; });   // also catches synchronous throws

  document.addEventListener('click', guarded(async e => {
    const act = e.target.closest('[data-action]');
    if (act && actions[act.dataset.action]) return actions[act.dataset.action]();
    const tb = e.target.closest('[data-tab]');
    if (tb) { tab = tb.dataset.tab; return ensure(tab).then(renderDetail).then(() => { const b = document.querySelector(`[data-tab="${tab}"]`); if (b) b.focus(); }); }
    const je = e.target.closest('[data-jump-ev]');
    if (je) {
      tab = 'evidence';
      return ensure(tab).then(renderDetail).then(() => {
        const el = document.getElementById('ev-' + je.dataset.jumpEv);
        if (el) el.scrollIntoView({behavior: 'smooth', block: 'center'});
      });
    }
    const gf = e.target.closest('[data-gfilter]');
    if (gf) { gFilter = gf.dataset.gfilter; return renderDetail(); }
    const tf = e.target.closest('[data-tlfilter]');
    if (tf) { tlFilter = tf.dataset.tlfilter; return renderDetail(); }
    const nd = e.target.closest('[data-node]');
    if (nd) { gNode = nd.dataset.node; return renderDetail(); }
    const ea = e.target.closest('[data-eact]');
    if (ea) {
      $('notice').textContent = '';
      await api(`/investigations/${selected}/entities/${ea.dataset.eid}/${ea.dataset.eact}`, {method: 'POST'});
      extra.entities = await api(`/investigations/${selected}/entities`);
      delete extra.graph;                      // confirmed entities are drawn on the graph: reload it next time
      return renderDetail();
    }
    const ta = e.target.closest('[data-tact]');
    if (ta) {
      const id = ta.dataset.tid, out = extra.plan.tasks.find(t => String(t.id) === id);
      if (ta.dataset.tact === 'approve' && out && !out.in_scope &&
          !confirm(`Approve scope expansion?\n\n${out.connector} on ${out.subject} is outside the investigation scope (${state.inv.target} and its subdomains). This will be logged.`)) return;
      if (ta.dataset.tact === 'approve' && out && out.in_scope && CONTACT.has(out.connector) &&
          !confirm(`This task sends ordinary web requests (robots.txt, security.txt and the home page) to ${out.subject}'s own server.\n\nOnly continue if you own it or are authorised to test it.`)) return;
      return planAction(() => api(`/investigations/${selected}/tasks/${id}/${ta.dataset.tact}`, {method: 'POST'}));
    }
    const item = e.target.closest('.item[data-id]');
    if (item) return select(Number(item.dataset.id));
  }));
  document.addEventListener('dblclick', guarded(e => {
    const nd = e.target.closest && e.target.closest('[data-node][data-url]');
    if (nd && /^https?:\/\//i.test(nd.dataset.url)) {
      window.open(nd.dataset.url, '_blank', 'noopener,noreferrer');
    }
  }));
  document.addEventListener('keydown', guarded(e => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const item = e.target.closest && e.target.closest('.item[data-id]');
    if (item) { e.preventDefault(); return select(Number(item.dataset.id)); }
    const nd = e.target.closest && e.target.closest('[data-node]');
    if (nd) { e.preventDefault(); gNode = nd.dataset.node; return renderDetail(); }
  }));

  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  $('restoreFile').addEventListener('change', guarded(async e => {
    const file = e.target.files[0];
    e.target.value = '';                               // allow choosing the same file again later
    if (!file) return;
    $('message').textContent = ''; $('notice').textContent = '';
    const head = new Uint8Array(await file.slice(0, 12).arrayBuffer());
    const encrypted = new TextDecoder().decode(head) === 'AIOSINTVAULT';
    let pw = '';
    if (encrypted) { pw = await askPassphrase(); if (!pw) return; }
    const send = confirm => api('/restore' + (confirm ? '?confirm=replace' : ''), {
      method: 'POST', headers: {'Content-Type': 'application/octet-stream', ...(pw ? {'X-Backup-Passphrase': pw} : {})}, body: file});
    const p = await send(false);                       // dry run: checks the file, changes nothing
    const targets = p.investigations.slice(0, 6).map(i => '  • ' + i.target).join('\n') +
      (p.investigations.length > 6 ? `\n  • …and ${p.investigations.length - 6} more` : '');
    const ok = confirm(
      `Replace ALL current data with this backup?\n\n` +
      `Backup: ${plural(p.investigations.length, 'investigation')}, ${plural(p.evidence, 'evidence record')}\n${targets || '  (empty)'}\n\n` +
      `Now: ${plural(p.current.investigations, 'investigation')}, ${plural(p.current.evidence, 'evidence record')} - these will be replaced. ` +
      `A copy of the current database is saved first in the data folder.\n\n` +
      (p.tasks_to_reapprove ? `${plural(p.tasks_to_reapprove, 'approved task')} will be set back to "proposed" so nothing runs without a fresh approval.\n\n` : '') +
      `The backup's evidence passed its integrity check.`);
    if (!ok) return;
    const r = await send(true);
    selected = null; state = null; extra = {}; verify = null;
    $('detail').innerHTML = '<div class="empty">Backup restored. Select an investigation to continue, or open the guide.</div>';
    await loadList();
    $('notice').textContent = `Restored ${plural(r.investigations.length, 'investigation')} and ${plural(r.evidence, 'evidence record')}. ` +
      `Your previous database was kept as ${r.safety_copy} in the data folder.` +
      (r.tasks_reset ? ` ${plural(r.tasks_reset, 'task')} set back to "proposed".` : '');
  }));

  $('createForm').addEventListener('submit', guarded(async e => {
    e.preventDefault();
    $('message').textContent = '';
    const targetType = document.querySelector('input[name="targetType"]:checked')?.value || 'domain';
    const x = await api('/investigations', {method: 'POST', body: JSON.stringify({
      title: $('title').value, target: $('target').value, purpose: $('purpose').value,
      authorised: $('auth').checked, target_type: targetType})});
    $('createForm').reset();
    // Reset radio buttons visual state
    document.querySelectorAll('.type-option').forEach(o => o.classList.remove('active'));
    document.querySelector('[data-ttype="domain"]').classList.add('active');
    updateFormForType('domain');
    await select(x.id);
  }));

  async function startQuickInvestigation() {
    const target = ($('quickTarget').value || '').trim();
    const targetType = $('quickType').value || 'person';
    if (target.length < 2) {
      $('quickMsg').textContent = 'Enter at least 2 characters for the individual or product name.';
      $('quickTarget').focus();
      return;
    }
    $('quickMsg').textContent = '';
    $('message').textContent = '';
    $('notice').textContent = '';
    const btn = $('quickStartBtn'), origText = btn.textContent;
    btn.disabled = true;
    btn.textContent = '⏳ Investigating…';
    try {
      const label = targetType === 'person' ? 'Individual' : 'Product';
      const x = await api('/investigations', {
        method: 'POST',
        body: JSON.stringify({
          title: `${label}: ${target}`.slice(0, 120),
          target,
          purpose: `Public-data investigation for ${label.toLowerCase()} "${target}" across all available open sources.`,
          authorised: true,
          target_type: targetType,
        }),
      });
      $('quickTarget').value = '';
      await select(x.id);
      await runNow(x.id);
    } catch (err) {
      $('quickMsg').textContent = err.message;
      throw err;
    } finally {
      btn.disabled = false;
      btn.textContent = origText;
    }
  }

  $('quickStartBtn').addEventListener('click', guarded(startQuickInvestigation));
  $('quickTarget').addEventListener('keydown', guarded(e => {
    if (e.key === 'Enter') {
      e.preventDefault();
      return startQuickInvestigation();
    }
  }));

  // ---------------------------------------------------------------- lock / unlock (passphrase vault)
  let vaultMode = 'unlock';
  async function openVault(mode) {
    vaultMode = mode;
    const lockMode = mode === 'lock', backupMode = mode === 'backup', askMode = mode === 'restorepw';
    const needsConfirm = lockMode || backupMode;
    let st = {available: true, safety_copies: 0, min_passphrase: 10};
    try { st = await api('/vault/status'); } catch { /* keep defaults */ }
    $('vaultTitle').textContent = lockMode ? 'Lock the workbench' : backupMode ? 'Encrypted backup' : askMode ? 'Encrypted backup file' : 'Workbench is locked';
    $('vaultText').textContent = backupMode
      ? `Downloads a copy of all your data, encrypted with a passphrase you choose now (at least ${st.min_passphrase} characters). It does not lock the workbench. There is NO recovery: without this passphrase the backup cannot be opened.`
      : askMode ? 'This backup file is encrypted. Enter the passphrase it was made with.'
      : lockMode
      ? `Encrypts all data with a passphrase (at least ${st.min_passphrase} characters) and removes the readable copy. There is NO recovery: if you forget it, the data cannot be opened. Reports and backups you downloaded earlier stay readable.`
      : 'Enter your passphrase to open your investigations.';
    $('vconfirmRow').hidden = !needsConfirm;
    $('vconfirm').required = needsConfirm;
    $('vcopyRow').hidden = !(lockMode && st.safety_copies > 0);
    $('vcopy').checked = false;
    $('vgo').textContent = lockMode ? 'Lock and encrypt' : backupMode ? 'Download encrypted backup' : askMode ? 'Continue' : 'Unlock';
    $('vcancel').hidden = mode === 'unlock';
    $('vpass').value = ''; $('vconfirm').value = ''; $('vmsg').textContent = '';
    if ((lockMode || backupMode) && !st.available) $('vmsg').textContent = "Locking needs the optional 'cryptography' package (pip install cryptography).";
    if ($('vault').hidden) vaultReturn = document.activeElement;
    $('vault').hidden = false;
    $('vpass').focus();
  }
  let vaultReturn = null;                               // where focus goes back to when the dialog closes
  function closeVault() {
    $('vault').hidden = true;
    if (askDone) { askDone(null); askDone = null; }
    if (vaultReturn && vaultReturn.isConnected) vaultReturn.focus();
    vaultReturn = null;
  }
  document.addEventListener('keydown', e => {
    if ($('vault').hidden) return;
    if (e.key === 'Escape' && !$('vcancel').hidden) { e.preventDefault(); closeVault(); return; }
    if (e.key === 'Tab') {                              // keep keyboard focus inside the dialog
      const f = [...$('vaultForm').querySelectorAll('input,button')].filter(x => !x.disabled && x.offsetParent !== null);
      if (!f.length) return;
      const first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      else if (!$('vaultForm').contains(document.activeElement)) { e.preventDefault(); first.focus(); }
    }
  });
  let askDone = null;                                   // resolves the passphrase prompt for an encrypted restore
  const askPassphrase = () => new Promise(res => { askDone = res; openVault('restorepw'); });
  $('vcancel').addEventListener('click', closeVault);
  $('vaultForm').addEventListener('submit', async e => {
    e.preventDefault();
    const lockMode = vaultMode === 'lock', btn = $('vgo');
    if (vaultMode === 'restorepw') {
      const pw = $('vpass').value, done = askDone; $('vpass').value = ''; askDone = null; closeVault();
      if (done) done(pw);
      return;
    }
    if (vaultMode === 'backup') {
      btn.disabled = true; $('vmsg').textContent = 'Encrypting…';
      try {
        const r = await fetch('/api/backup/encrypted', {method: 'POST', headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({passphrase: $('vpass').value, confirm: $('vconfirm').value})});
        if (!r.ok) { const d = await r.json().catch(() => null); throw new Error((d && d.detail) || `Request failed (${r.status})`); }
        const a = document.createElement('a');
        a.href = URL.createObjectURL(await r.blob());
        a.download = `ai_osint_backup_${new Date().toISOString().slice(0, 10)}.sqlite3.vault`;
        a.click(); URL.revokeObjectURL(a.href);
        $('vpass').value = ''; $('vconfirm').value = ''; closeVault();
        $('notice').textContent = 'Encrypted backup downloaded. Keep the passphrase safe: it cannot be recovered.';
      } catch (err) { $('vmsg').textContent = err.message; }
      finally { btn.disabled = false; }
      return;
    }
    btn.disabled = true; $('vmsg').textContent = lockMode ? 'Encrypting…' : 'Unlocking…';
    try {
      const body = lockMode
        ? {passphrase: $('vpass').value, confirm: $('vconfirm').value, delete_safety_copies: $('vcopy').checked}
        : {passphrase: $('vpass').value};
      await api(lockMode ? '/vault/lock' : '/vault/unlock', {method: 'POST', body: JSON.stringify(body)});
      $('vpass').value = ''; $('vconfirm').value = '';
      if (lockMode) { openVault('unlock'); $('notice').textContent = 'Locked. Your data is encrypted.'; }
      else { $('vault').hidden = true; $('notice').textContent = ''; location.reload(); }
    } catch (err) { $('vmsg').textContent = err.message; }
    finally { btn.disabled = false; }
  });

  // ---------------------------------------------------------------- AI Assistant Chatbot
  let chatHistory = [];
  let chatBusy = false;

  function formatChatText(raw) {
    // Escape everything first, then turn https:// URLs into safe clickable links
    return esc(raw).replace(/https?:\/\/[^\s)<>"']+/g, url => {
      const clean = url.replace(/[.,;:]+$/, '');
      const trail = url.slice(clean.length);
      return `<a href="${clean}" target="_blank" rel="noopener noreferrer">${clean} ↗</a>${trail}`;
    });
  }

  function updateChatContext() {
    const ctxEl = $('chatContext');
    if (!ctxEl) return;
    if (state && state.inv) {
      ctxEl.textContent = `Context: ${state.inv.target} (${state.inv.target_type || 'domain'})`;
    } else {
      ctxEl.textContent = 'General Workbench Help';
    }
    const cw = $('chatConsentWrap');
    if (cw) {
      const showConsent = Boolean(aiInfo.enabled && aiInfo.leaves_machine);
      cw.hidden = !showConsent;
      if (showConsent && $('chatConsentLabel')) {
        $('chatConsentLabel').textContent = `Allow sending investigation context to ${aiInfo.provider} (${aiInfo.model})`;
      }
    }
  }

  function renderChat() {
    const log = $('chatLog');
    if (!log) return;
    if (!chatHistory.length) {
      log.innerHTML = '<div class="chat-msg bot"><div class="chat-meta">Local Workbench Assistant</div>' +
        'Ask me how to run Domain, Individual, Product, or Social Media investigations, or ask me to summarize the currently selected investigation.</div>';
      return;
    }
    log.innerHTML = chatHistory.map(m =>
      `<div class="chat-msg ${m.role === 'user' ? 'user' : 'bot'}">` +
      (m.meta ? `<div class="chat-meta">${esc(m.meta)}</div>` : '') +
      (m.role === 'user' ? esc(m.content) : formatChatText(m.content)) +
      `</div>`
    ).join('');
    log.scrollTop = log.scrollHeight;
  }

  function toggleChat(open) {
    const panel = $('chatPanel'), fab = $('chatFab');
    if (!panel || !fab) return;
    const willOpen = typeof open === 'boolean' ? open : panel.hidden;
    panel.hidden = !willOpen;
    fab.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    if (willOpen) {
      updateChatContext();
      renderChat();
      $('chatInput').focus();
    }
  }

  async function sendChat(overrideText) {
    if (chatBusy) return;
    const inp = $('chatInput');
    const text = (typeof overrideText === 'string' ? overrideText : inp.value).trim();
    if (!text) return;
    if (typeof overrideText !== 'string') inp.value = '';
    chatHistory.push({role: 'user', content: text});
    chatBusy = true;
    $('chatSend').disabled = true;
    renderChat();
    try {
      const consented = !aiInfo.leaves_machine || Boolean($('chatConsent') && $('chatConsent').checked);
      const res = await api('/chat', {
        method: 'POST',
        body: JSON.stringify({
          message: text,
          investigation_id: selected,
          history: chatHistory.slice(-8, -1).map(m => ({role: m.role, content: m.content})),
          confirm_send: consented,
        }),
      });
      chatHistory.push({role: 'assistant', content: res.reply, meta: res.mode || 'Assistant'});
    } catch (err) {
      chatHistory.push({role: 'assistant', content: `Error: ${err.message}`, meta: 'System'});
    } finally {
      chatBusy = false;
      $('chatSend').disabled = false;
      renderChat();
    }
  }

  if ($('chatFab')) {
    $('chatFab').addEventListener('click', () => toggleChat());
    $('chatClose').addEventListener('click', () => toggleChat(false));
    $('chatClear').addEventListener('click', () => { chatHistory = []; renderChat(); });
    $('chatSend').addEventListener('click', () => sendChat());
    $('chatInput').addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); sendChat(); }
    });
    document.querySelectorAll('[data-chat-prompt]').forEach(btn => {
      btn.addEventListener('click', () => sendChat(btn.dataset.chatPrompt));
    });
    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && $('vault').hidden && !$('chatPanel').hidden) {
        toggleChat(false);
        $('chatFab').focus();
      }
    });
    renderChat();
  }

  api('/vault/status').then(s => { if (s.locked) openVault('unlock'); }).catch(() => {});
  api('/ai/status').then(s => { aiInfo = s; updateChatContext(); }).catch(() => {});
  loadList().then(() => { if (!selected) $('detail').innerHTML = guideHTML(); }).catch(e => { $('message').textContent = e.message; });
})();
