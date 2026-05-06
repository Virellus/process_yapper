'use strict';

// ── State ─────────────────────────────────────────────────────────────────────
let allNodes = [], allLinks = [];
let selectedPid   = null;
let killTargetPid = null;
let killScope  = 'target';
let killSignal = 'SIGKILL';

// Active filters
let filterUser  = null;   // username string or null
let filterFlag  = null;   // flag id string or null
let filterState = 'all';  // state char or 'all'
let searchQuery = '';

let simulation, svgEl, gEl, linkSel, nodeSel;
const nodeMap = new Map();   // pid → node datum

// ── Colour helpers ────────────────────────────────────────────────────────────
const SEV_COLOR = score =>
  score >= 70 ? '#f85149' :
  score >= 40 ? '#f0883e' :
  score >= 15 ? '#d29922' : '#3fb950';

const USER_COLOR = user => {
  if (user === 'root') return '#f0883e';
  if (['www-data','nobody','daemon'].includes(user)) return '#bc8cff';
  if (user.startsWith('_') || user.startsWith('systemd')) return '#58a6ff';
  return '#8b949e';
};

const R_INNER = d => d.score >= 70 ? 13 : d.score >= 40 ? 11 : 9;
const R_OUTER = d => R_INNER(d) + 4;

// ── Graph init ────────────────────────────────────────────────────────────────
function initGraph() {
  const wrap = document.getElementById('graph-wrap');
  const W = wrap.clientWidth, H = wrap.clientHeight;

  svgEl = d3.select('#graph').attr('width', W).attr('height', H);

  // Defs: arrow markers + glow filters
  const defs = svgEl.append('defs');

  ['#8b949e','#d29922','#f0883e','#f85149'].forEach((col, i) => {
    const fid = `glow${i}`;
    const f = defs.append('filter').attr('id', fid).attr('x','-50%').attr('y','-50%').attr('width','200%').attr('height','200%');
    f.append('feGaussianBlur').attr('stdDeviation', 3 + i * 1.5).attr('result','blur');
    f.append('feMerge').selectAll('feMergeNode').data(['blur','SourceGraphic']).join('feMergeNode').attr('in', d => d);
  });

  // Arrow marker
  defs.append('marker')
    .attr('id','arrow').attr('viewBox','0 -4 8 8')
    .attr('refX', 22).attr('refY', 0)
    .attr('markerWidth', 5).attr('markerHeight', 5)
    .attr('orient','auto')
    .append('path').attr('d','M0,-4L8,0L0,4').attr('fill','#3d4a5a');

  // Dot grid background
  const pat = defs.append('pattern')
    .attr('id','dotgrid').attr('width',28).attr('height',28)
    .attr('patternUnits','userSpaceOnUse');
  pat.append('circle').attr('cx',1).attr('cy',1).attr('r',0.8).attr('fill','#1c2128');

  svgEl.insert('rect','g')
    .attr('width','100%').attr('height','100%')
    .attr('fill','url(#dotgrid)');

  const zoom = d3.zoom().scaleExtent([0.04, 10])
    .on('zoom', e => gEl.attr('transform', e.transform));
  svgEl.call(zoom).on('dblclick.zoom', null);
  svgEl.on('click', e => { if (e.target.tagName === 'svg' || e.target.tagName === 'rect') deselect(); });

  gEl = svgEl.append('g');
  gEl.append('g').attr('class','links-layer');
  gEl.append('g').attr('class','nodes-layer');

  simulation = d3.forceSimulation()
    .force('link',      d3.forceLink().id(d => d.pid).distance(85).strength(0.35))
    .force('charge',    d3.forceManyBody().strength(-280).distanceMax(350))
    .force('center',    d3.forceCenter(W / 2, H / 2))
    .force('collision', d3.forceCollide().radius(d => R_OUTER(d) + 8))
    .alphaDecay(0.025)
    .on('tick', ticked);
}

// ── Visibility filter ─────────────────────────────────────────────────────────
function isVisible(d) {
  if (filterUser  && d.user !== filterUser) return false;
  if (filterFlag  && !(d.flag_ids || []).includes(filterFlag)) return false;
  if (filterState !== 'all' && d.status !== filterState) return false;
  if (searchQuery) {
    const q = searchQuery;
    return (
      d.name.toLowerCase().includes(q) ||
      d.user.toLowerCase().includes(q) ||
      d.exe.toLowerCase().includes(q)  ||
      String(d.pid) === q ||
      (d.flag_ids || []).some(f => f.includes(q))
    );
  }
  return true;
}

// ── Graph update ──────────────────────────────────────────────────────────────
function updateGraph(data) {
  const newNodes = data.nodes || [];
  const newLinks = data.links || [];

  const total    = newNodes.length;
  const flagged  = newNodes.filter(n => n.flag_ids?.length).length;
  const critical = newNodes.filter(n => n.score >= 70).length;

  el('stat-total').textContent = total;
  el('stat-flagged').textContent = flagged;
  el('stat-flagged').className = 'val' + (flagged  > 0 ? ' warn' : '');
  el('stat-critical').textContent = critical;
  el('stat-critical').className = 'val' + (critical > 0 ? ' danger' : '');

  const oldPidSet = new Set(allNodes.map(n => n.pid));
  const newPidSet = new Set(newNodes.map(n => n.pid));
  const W = +svgEl.attr('width'), H = +svgEl.attr('height');

  // Update existing
  newNodes.filter(n => oldPidSet.has(n.pid)).forEach(nd => {
    const prev = nodeMap.get(nd.pid);
    if (prev) Object.assign(prev, nd);
  });

  // Add new — mark as new-spawn for flash
  const newSpawnPids = new Set(data.new_pids || []);
  newNodes.filter(n => !oldPidSet.has(n.pid)).forEach(nd => {
    nd.x = W/2 + (Math.random()-.5)*200;
    nd.y = H/2 + (Math.random()-.5)*200;
    nd._isNew = newSpawnPids.has(nd.pid);
    nodeMap.set(nd.pid, nd);
  });

  // Remove dead
  allNodes.filter(n => !newPidSet.has(n.pid)).forEach(n => nodeMap.delete(n.pid));

  allNodes = Array.from(nodeMap.values());
  allLinks = newLinks
    .filter(l => {
      const s = l.source?.pid ?? l.source, t = l.target?.pid ?? l.target;
      return nodeMap.has(s) && nodeMap.has(t);
    })
    .map(l => ({ source: l.source?.pid ?? l.source, target: l.target?.pid ?? l.target }));

  // Push events to feed
  (data.events || []).forEach(pushEvent);

  renderGraph();
  buildSidebar();
}

// ── Render ────────────────────────────────────────────────────────────────────
function renderGraph() {
  const linksLayer = gEl.select('.links-layer');
  const nodesLayer = gEl.select('.nodes-layer');

  // Curved links
  linkSel = linksLayer.selectAll('.link')
    .data(allLinks, d => `${d.source?.pid ?? d.source}-${d.target?.pid ?? d.target}`)
    .join(
      enter => enter.append('path').attr('class', 'link').attr('marker-end','url(#arrow)'),
      update => update,
      exit => exit.remove()
    )
    .classed('flagged', d => {
      const t = nodeMap.get(d.target?.pid ?? d.target);
      return t && t.score >= 40;
    })
    .style('stroke', d => {
      const t = nodeMap.get(d.target?.pid ?? d.target);
      return t ? SEV_COLOR(t.score) + '55' : '#30363d';
    });

  // Nodes
  nodeSel = nodesLayer.selectAll('.node')
    .data(allNodes, d => d.pid)
    .join(
      enter => {
        const g = enter.append('g').attr('class','node')
          .call(d3.drag()
            .on('start', dragStart)
            .on('drag',  dragged)
            .on('end',   dragEnd))
          .on('click', (e, d) => { e.stopPropagation(); selectNode(d.pid); });

        // Pulse ring for critical nodes
        g.append('circle').attr('class','pulse-circle')
          .style('display', d => d.score >= 70 ? null : 'none')
          .style('stroke', d => SEV_COLOR(d.score))
          .attr('r', d => R_INNER(d));

        // Outer ring
        g.append('circle').attr('class','outer-ring')
          .attr('r', d => R_OUTER(d))
          .style('stroke', d => SEV_COLOR(d.score))
          .style('fill', 'none');

        // Inner filled circle
        g.append('circle').attr('class','inner-circle')
          .attr('r', d => R_INNER(d))
          .style('fill',   d => SEV_COLOR(d.score))
          .style('stroke', d => SEV_COLOR(d.score));

        // Process name label
        g.append('text').attr('class','label-name')
          .attr('dy', d => R_OUTER(d) + 11)
          .text(d => d.name.length > 16 ? d.name.slice(0,14)+'…' : d.name);

        // PID + user sub-label
        g.append('text').attr('class','label-sub')
          .attr('dy', d => R_OUTER(d) + 21)
          .text(d => `${d.pid} · ${d.user}`);

        // Tooltip
        g.append('title').text(d =>
          `${d.name} (PID ${d.pid})\nUser: ${d.user}  Status: ${d.status}\nCPU: ${d.cpu}%  MEM: ${d.mem_mb}MB\nScore: ${d.score}${d.flag_ids?.length ? '\n⚑ ' + d.flag_ids.join(', ') : ''}`
        );

        return g;
      },
      update => {
        update.select('.pulse-circle')
          .style('display', d => d.score >= 70 ? null : 'none')
          .style('stroke', d => SEV_COLOR(d.score));
        update.select('.outer-ring')
          .attr('r', d => R_OUTER(d))
          .style('stroke', d => SEV_COLOR(d.score));
        update.select('.inner-circle')
          .attr('r', d => R_INNER(d))
          .style('fill',   d => SEV_COLOR(d.score))
          .style('stroke', d => SEV_COLOR(d.score));
        update.select('.label-name')
          .attr('dy', d => R_OUTER(d) + 11)
          .text(d => d.name.length > 16 ? d.name.slice(0,14)+'…' : d.name);
        update.select('.label-sub')
          .attr('dy', d => R_OUTER(d) + 21)
          .text(d => `${d.pid} · ${d.user}`);
        update.select('title').text(d =>
          `${d.name} (PID ${d.pid})\nUser: ${d.user}  Status: ${d.status}\nCPU: ${d.cpu}%  MEM: ${d.mem_mb}MB\nScore: ${d.score}${d.flag_ids?.length ? '\n⚑ ' + d.flag_ids.join(', ') : ''}`
        );
        return update;
      },
      exit => exit.remove()
    );

  // Apply glow filter based on score
  nodeSel.select('.inner-circle')
    .style('filter', d =>
      d.score >= 70 ? 'url(#glow3)' :
      d.score >= 40 ? 'url(#glow2)' :
      d.score >= 15 ? 'url(#glow1)' : null
    );

  nodeSel.classed('selected', d => d.pid === selectedPid);

  // Flash new processes then remove the class after animation
  nodeSel.filter(d => d._isNew).classed('new-spawn', true)
    .each(d => {
      setTimeout(() => {
        d._isNew = false;
        nodeSel?.filter(n => n.pid === d.pid).classed('new-spawn', false);
      }, 2500);
    });

  applyFilters();

  simulation.nodes(allNodes);
  simulation.force('link').links(allLinks);
  simulation.alpha(0.08).restart();
}

function ticked() {
  linkSel?.attr('d', d => {
    const sx = d.source.x ?? 0, sy = d.source.y ?? 0;
    const tx = d.target.x ?? 0, ty = d.target.y ?? 0;
    const mx = (sx + tx) / 2, my = (sy + ty) / 2;
    const dx = tx - sx, dy = ty - sy;
    const nx = -dy * 0.2, ny = dx * 0.2;  // perpendicular offset for curve
    return `M${sx},${sy} Q${mx+nx},${my+ny} ${tx},${ty}`;
  });
  nodeSel?.attr('transform', d => `translate(${d.x ?? 0},${d.y ?? 0})`);
}

// ── Drag ──────────────────────────────────────────────────────────────────────
function dragStart(e, d) { if (!e.active) simulation.alphaTarget(0.3).restart(); d.fx=d.x; d.fy=d.y; }
function dragged(e, d)   { d.fx=e.x; d.fy=e.y; }
function dragEnd(e, d)   { if (!e.active) simulation.alphaTarget(0); d.fx=null; d.fy=null; }

// ── Filter application ────────────────────────────────────────────────────────
function applyFilters() {
  nodeSel?.classed('dimmed', d => !isVisible(d));
  linkSel?.classed('dimmed', d => {
    const s = nodeMap.get(d.source?.pid ?? d.source);
    const t = nodeMap.get(d.target?.pid ?? d.target);
    return !isVisible(s) || !isVisible(t);
  });
}

// ── Sidebar builder ───────────────────────────────────────────────────────────
function buildSidebar() {
  buildUserFilter();
  buildFlagFilter();
}

function buildUserFilter() {
  // Aggregate user → {count, maxScore}
  const userMap = new Map();
  allNodes.forEach(n => {
    if (!userMap.has(n.user)) userMap.set(n.user, { count: 0, maxScore: 0, flagged: 0 });
    const u = userMap.get(n.user);
    u.count++;
    u.maxScore = Math.max(u.maxScore, n.score);
    if (n.flag_ids?.length) u.flagged++;
  });

  const sorted = [...userMap.entries()].sort((a,b) => b[1].maxScore - a[1].maxScore || b[1].count - a[1].count);

  const container = el('user-filter-list');
  container.innerHTML = '';

  // "All" chip
  const allChip = mkChip('All users', null, null, null, allNodes.length, false);
  allChip.classList.toggle('active', filterUser === null);
  allChip.onclick = () => { filterUser = null; buildSidebar(); applyFilters(); };
  container.appendChild(allChip);

  sorted.forEach(([user, info]) => {
    const chip = mkChip(user, USER_COLOR(user), info.maxScore, info.flagged, info.count, info.flagged > 0);
    chip.classList.toggle('active', filterUser === user);
    chip.onclick = () => {
      filterUser = filterUser === user ? null : user;
      buildSidebar();
      applyFilters();
    };
    container.appendChild(chip);
  });
}

function mkChip(label, dotColor, score, flagged, count, hasWarn) {
  const div = document.createElement('div');
  div.className = 'user-chip';
  const scoreCol = score != null ? SEV_COLOR(score) : '#8b949e';
  div.innerHTML = `
    ${dotColor ? `<div class="u-dot" style="background:${scoreCol};box-shadow:0 0 4px ${scoreCol}66"></div>` : ''}
    <span class="u-name">${esc(label)}</span>
    ${hasWarn ? `<span class="u-warn">⚑${flagged}</span>` : ''}
    <span class="u-count">${count}</span>
  `;
  return div;
}

function buildFlagFilter() {
  // Aggregate flag_id → count
  const flagMap = new Map();
  allNodes.forEach(n => {
    (n.flag_ids || []).forEach(f => {
      flagMap.set(f, (flagMap.get(f) || 0) + 1);
    });
  });

  const container = el('flag-filter-list');
  container.innerHTML = '';

  if (flagMap.size === 0) {
    container.innerHTML = '<div style="font-size:11px;color:var(--muted);padding:4px 0">No flags detected</div>';
    return;
  }

  // "All" entry
  const allDiv = document.createElement('div');
  allDiv.className = 'flag-chip' + (filterFlag === null ? ' active' : '');
  allDiv.innerHTML = `<div class="f-dot" style="background:var(--green)"></div><span>All</span>`;
  allDiv.onclick = () => { filterFlag = null; buildFlagFilter(); applyFilters(); };
  container.appendChild(allDiv);

  const sorted = [...flagMap.entries()].sort((a,b) => b[1]-a[1]);
  sorted.forEach(([fid, count]) => {
    const div = document.createElement('div');
    div.className = 'flag-chip' + (filterFlag === fid ? ' active' : '');
    const label = fid.replace(/_/g,' ');
    div.innerHTML = `<div class="f-dot"></div><span style="flex:1">${esc(label)}</span><span class="f-count">${count}</span>`;
    div.onclick = () => {
      filterFlag = filterFlag === fid ? null : fid;
      buildFlagFilter();
      applyFilters();
    };
    container.appendChild(div);
  });
}

// ── State filter ──────────────────────────────────────────────────────────────
function filterState_(chip) {
  document.querySelectorAll('#state-filter-list .filter-chip').forEach(c => c.classList.remove('active'));
  chip.classList.add('active');
  filterState = chip.dataset.state;
  applyFilters();
}
// Expose as global
window.filterState = filterState_;

// ── Sort ──────────────────────────────────────────────────────────────────────
function applySort(val) {
  if (val === 'none') return;
  const W = +svgEl.attr('width'), H = +svgEl.attr('height');
  const sorted = [...allNodes].sort((a,b) => {
    if (val === 'score') return b.score - a.score;
    if (val === 'cpu')   return b.cpu   - a.cpu;
    if (val === 'mem')   return b.mem_mb - a.mem_mb;
    if (val === 'pid')   return a.pid   - b.pid;
    return 0;
  });
  // Arrange in a rough grid — high scorers go top-left
  sorted.forEach((n, i) => {
    const cols = Math.ceil(Math.sqrt(sorted.length));
    const col = i % cols, row = Math.floor(i / cols);
    n.fx = 100 + col * 120;
    n.fy = 80  + row * 100;
  });
  simulation.alpha(0.5).restart();
  setTimeout(() => {
    allNodes.forEach(n => { n.fx = null; n.fy = null; });
    simulation.alpha(0.1).restart();
  }, 3000);
}
window.applySort = applySort;

// ── Tree computation ──────────────────────────────────────────────────────────
function computeTreePids(pid) {
  const ancestors = [];
  const descendants = [];

  // Walk up to root
  let cur = nodeMap.get(pid)?.ppid;
  const seenUp = new Set([pid]);
  while (cur && nodeMap.has(cur) && !seenUp.has(cur)) {
    seenUp.add(cur);
    ancestors.push(cur);
    cur = nodeMap.get(cur)?.ppid;
  }

  // Walk down recursively
  const queue = [...(nodeMap.get(pid)?.children || [])];
  const seenDown = new Set();
  while (queue.length) {
    const cp = queue.pop();
    if (seenDown.has(cp)) continue;
    seenDown.add(cp);
    descendants.push(cp);
    queue.push(...(nodeMap.get(cp)?.children || []));
  }

  return {
    ancestors,
    descendants,
    all: new Set([...ancestors, pid, ...descendants]),
  };
}

function applyTreeHighlight(pid, tree) {
  nodeSel
    ?.classed('tree-ancestor',  d => tree.ancestors.includes(d.pid))
    .classed('tree-self',       d => d.pid === pid)
    .classed('tree-child',      d => tree.descendants.includes(d.pid))
    .classed('non-tree',        d => !tree.all.has(d.pid))
    .classed('selected',        d => d.pid === pid);

  linkSel?.classed('tree-ancestor-path',    d => {
    const s = d.source?.pid ?? d.source, t = d.target?.pid ?? d.target;
    return tree.ancestors.includes(s) || tree.ancestors.includes(t);
  })
  .classed('tree-descendant-path', d => {
    const s = d.source?.pid ?? d.source, t = d.target?.pid ?? d.target;
    return tree.descendants.includes(s) || tree.descendants.includes(t);
  })
  .classed('non-tree', d => {
    const s = d.source?.pid ?? d.source, t = d.target?.pid ?? d.target;
    return !tree.all.has(s) && !tree.all.has(t);
  });
}

function clearTreeHighlight() {
  nodeSel
    ?.classed('tree-ancestor', false)
    .classed('tree-self',      false)
    .classed('tree-child',     false)
    .classed('non-tree',       false);
  linkSel
    ?.classed('tree-ancestor-path',    false)
    .classed('tree-descendant-path',   false)
    .classed('non-tree',               false);
}

// ── Inspector ─────────────────────────────────────────────────────────────────
function selectNode(pid) {
  selectedPid = pid;
  const tree = computeTreePids(pid);
  applyTreeHighlight(pid, tree);
  openInspector(pid, tree);
}

function deselect() {
  selectedPid = null;
  clearTreeHighlight();
  nodeSel?.classed('selected', false);
  el('inspector').classList.remove('open');
  applyFilters();
  adjustFeedRight();
}

async function openInspector(pid, tree) {
  el('inspector').classList.add('open');
  adjustFeedRight();
  el('insp-name').textContent = '...';
  el('insp-pid').textContent = `PID ${pid}`;
  el('inspector-body').innerHTML = '<div style="color:var(--muted);padding:20px;text-align:center">Loading...</div>';

  try {
    const r = await fetch(`/api/process/${pid}`);
    if (!r.ok) throw new Error('gone');
    renderInspector(await r.json(), tree || computeTreePids(pid));
  } catch {
    el('inspector-body').innerHTML = `<div style="color:var(--red);padding:20px">Process ${pid} not found (may have exited)</div>`;
  }
}

// ── Tree panel renderer ───────────────────────────────────────────────────────
function renderTreeNode(pid, depth, selfPid, isAncestor) {
  const n = nodeMap.get(pid);
  if (!n) return '';
  const col   = SEV_COLOR(n.score);
  const isSelf = pid === selfPid;
  const indent = depth * 14;
  const connector = depth === 0 ? '' : '└─';
  const scoreTag = n.score > 0
    ? `<span class="tree-node-score" style="color:${col}">⚑${n.score}</span>` : '';
  const selfBadge = isSelf ? `<span class="tree-self-badge">YOU ARE HERE</span>` : '';
  const checkbox = !isAncestor
    ? `<input type="checkbox" class="kill-check" value="${pid}" ${!isAncestor ? 'checked' : ''} onchange="updateKillCount()">`
    : `<input type="checkbox" class="kill-check" value="${pid}" onchange="updateKillCount()">`;

  let html = `<div class="tree-item ${isSelf?'is-self':''} ${isAncestor?'is-ancestor':''}" style="padding-left:${indent}px">
    ${checkbox}
    <span class="tree-connector">${connector}</span>
    <span class="tree-node-name" style="color:${isSelf?'#fff':col}" onclick="selectNode(${pid})">${esc(n.name)}</span>
    <span class="tree-node-pid">${pid}</span>
    <span class="tree-node-user">${esc(n.user)}</span>
    ${selfBadge}${scoreTag}
  </div>`;

  if (!isAncestor) {
    (n.children || []).forEach(cpid => {
      html += renderTreeNode(cpid, depth + 1, selfPid, false);
    });
  }
  return html;
}

function buildTreePanel(d, tree) {
  const rootAncestor = tree.ancestors.length ? tree.ancestors[tree.ancestors.length - 1] : null;

  let html = `<div class="tree-panel">
    <div class="tree-controls">
      <button class="tree-ctrl-btn" onclick="checkAll(true)">Check All</button>
      <button class="tree-ctrl-btn" onclick="checkAll(false)">Uncheck All</button>
      <button class="tree-ctrl-btn" onclick="checkSubtreeOnly(${d.pid})">Subtree Only</button>
    </div>`;

  // Ancestors (top-down from root)
  if (tree.ancestors.length) {
    const ordered = [...tree.ancestors].reverse(); // root first
    ordered.forEach((apid, i) => {
      html += renderTreeNode(apid, i, d.pid, true);
    });
  }

  // Selected node + its descendants
  const selfDepth = tree.ancestors.length;
  html += renderTreeNode(d.pid, selfDepth, d.pid, false);

  // Kill bar
  const totalKillable = 1 + tree.descendants.length;
  html += `<div class="kill-bar">
    <span class="kill-bar-count" id="kill-count-label">${totalKillable} selected</span>
    <select class="kill-sig-mini" id="tree-sig-select">
      <option value="SIGKILL">SIGKILL</option>
      <option value="SIGTERM">SIGTERM</option>
      <option value="SIGSTOP">SIGSTOP</option>
    </select>
    <button class="btn-kill-checked" id="btn-kill-checked" onclick="killChecked()">⚡ Kill Checked</button>
  </div></div>`;

  return html;
}

function updateKillCount() {
  const checked = document.querySelectorAll('.kill-check:checked').length;
  const lbl = el('kill-count-label');
  if (lbl) lbl.textContent = `${checked} selected`;
  const btn = el('btn-kill-checked');
  if (btn) btn.disabled = checked === 0;
}

window.checkAll = (state) => {
  document.querySelectorAll('.kill-check').forEach(c => { c.checked = state; });
  updateKillCount();
};

window.checkSubtreeOnly = (selfPid) => {
  document.querySelectorAll('.kill-check').forEach(c => {
    const pid = parseInt(c.value);
    const n = nodeMap.get(pid);
    // Check self + descendants, uncheck ancestors
    const isAncestor = c.closest('.is-ancestor') !== null;
    c.checked = !isAncestor;
  });
  updateKillCount();
};

window.killChecked = async () => {
  const pids = [...document.querySelectorAll('.kill-check:checked')].map(c => parseInt(c.value));
  if (!pids.length) return;
  const sig = el('tree-sig-select')?.value || 'SIGKILL';

  let killed = 0, failed = 0;
  await Promise.all(pids.map(async pid => {
    try {
      const r = await fetch(`/api/process/${pid}/kill`, {
        method: 'POST',
        headers: {'Content-Type':'application/json'},
        body: JSON.stringify({scope:'target', signal: sig}),
      });
      const data = await r.json();
      if (data.results?.[0]?.ok) killed++; else failed++;
    } catch { failed++; }
  }));

  showBanner(`${sig} sent to ${killed} process(es)${failed ? ` (${failed} failed)` : ''}`, killed > 0);
  deselect();
};

function renderInspector(d, tree) {
  el('insp-name').textContent = d.name;
  el('insp-pid').textContent = `PID ${d.pid}  ·  PPID ${d.ppid}`;

  // Ancestry breadcrumb
  const bar = el('ancestry-bar');
  bar.innerHTML = '';
  (d.ancestry || []).forEach((a, i) => {
    if (i > 0) { const s = document.createElement('span'); s.className='ancestry-sep'; s.textContent=' › '; bar.appendChild(s); }
    const item = document.createElement('span');
    item.className = 'ancestry-item';
    item.textContent = `${a.name}(${a.pid})`;
    item.onclick = () => selectNode(a.pid);
    bar.appendChild(item);
  });

  const uptime = d.uptime_seconds >= 3600
    ? `${Math.floor(d.uptime_seconds/3600)}h ${Math.floor((d.uptime_seconds%3600)/60)}m`
    : d.uptime_seconds >= 60 ? `${Math.floor(d.uptime_seconds/60)}m ${d.uptime_seconds%60}s`
    : `${d.uptime_seconds}s`;

  const stateLabel = {R:'Running',S:'Sleeping',D:'Disk wait',Z:'Zombie',T:'Stopped'};
  const stateClass = {R:'good',Z:'danger',D:'warn',T:'warn'};
  const scoreCol = SEV_COLOR(d.score);

  let html = `
  <div class="info-section">
    <h3>Identity</h3>
    ${row('Name',    esc(d.name))}
    ${row('PID',     d.pid)}
    ${row('PPID',    d.ppid)}
    ${row('User',    `<span class="info-value ${d.uid===0?'warn':''}">${esc(d.user)} (uid ${d.uid})</span>`)}
    ${row('Status',  `<span class="info-value ${stateClass[d.status]||''}">${stateLabel[d.status]||d.status}</span>`)}
    ${row('Threads', d.threads)}
    ${row('Uptime',  uptime)}
  </div>
  <div class="info-section">
    <h3>Paths</h3>
    ${row('Exe',     `<span class="info-value mono ${d.exe?.includes('/tmp')?'danger':''}">${esc(d.exe||'(none)')}</span>`)}
    ${row('CWD',     `<span class="info-value mono ${d.cwd?.includes('/tmp')?'danger':''}">${esc(d.cwd||'?')}</span>`)}
    ${row('Cmdline', `<span class="info-value mono" style="font-size:10px;white-space:pre-wrap;word-break:break-all">${esc((d.cmdline||'').slice(0,300))}</span>`)}
  </div>
  <div class="info-section">
    <h3>Resources</h3>
    ${row('CPU',    `${d.cpu_percent}%`)}
    ${row('RSS',    `${d.mem_rss_mb} MB`)}
    ${row('VSZ',    `${d.mem_vss_mb} MB`)}
    ${row('FDs',    d.open_fds)}
  </div>`;

  // Suspicion
  html += `<div class="info-section"><h3>Suspicion Indicators</h3>
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px">
    <span style="font-size:24px;font-weight:700;color:${scoreCol};text-shadow:0 0 12px ${scoreCol}88">${d.score}</span>
    <div style="flex:1">
      <div style="font-size:10px;color:var(--muted);margin-bottom:4px">Score / 100</div>
      <div class="score-bar-wrap"><div class="score-bar" style="width:${d.score}%;background:${scoreCol}"></div></div>
    </div>
  </div>`;

  if (d.flags?.length) {
    d.flags.forEach(f => {
      const sev = f.weight>=45?'critical':f.weight>=30?'high':'medium';
      const col = f.weight>=45?'var(--red)':f.weight>=30?'var(--orange)':'var(--yellow)';
      html += `<div class="flag-item ${sev}">
        <div class="flag-label" style="color:${col}">${esc(f.label)}</div>
        <div class="flag-detail">${esc(f.detail)}</div>
      </div>`;
    });
  } else {
    html += `<div style="color:var(--green);font-size:12px">No suspicious indicators.</div>`;
  }
  html += '</div>';

  // Network
  if (d.net_connections?.length) {
    html += `<div class="info-section"><h3>Network (${d.net_connections.length})</h3>`;
    d.net_connections.forEach(c => {
      html += `<div class="net-conn">
        <div><div style="font-size:11px">${esc(c.local)} → ${esc(c.remote)}</div>
        <div style="font-size:10px;color:var(--muted)">${c.proto.toUpperCase()}</div></div>
        <span class="state ${c.state}">${esc(c.state)}</span>
      </div>`;
    });
    html += '</div>';
  }

  // Open files
  if (d.open_files?.length) {
    html += `<div class="info-section"><h3>Open Files (${d.open_fds} fds, showing ${d.open_files.length})</h3>`;
    d.open_files.forEach(f => {
      const danger = f.includes('/dev/input')||f.includes('/etc/shadow')||f.includes('/etc/gshadow');
      html += `<div style="font-size:11px;font-family:monospace;padding:3px 0;color:${danger?'var(--red)':'var(--muted)'}">${esc(f)}</div>`;
    });
    html += '</div>';
  }

  // Children
  if (d.children?.length) {
    html += `<div class="info-section"><h3>Children (${d.children.length})</h3>`;
    d.children.forEach(cpid => {
      const cn = nodeMap.get(cpid);
      const col = cn ? SEV_COLOR(cn.score) : 'var(--muted)';
      html += `<div style="padding:4px 0;font-size:12px;cursor:pointer;color:${col}" onclick="selectNode(${cpid})">
        ↳ PID ${cpid}${cn ? ` — ${esc(cn.name)} (${esc(cn.user)})` : ''}
      </div>`;
    });
    html += '</div>';
  }

  // Tree panel goes at the top of the inspector
  const treeHtml = buildTreePanel(d, tree);
  el('inspector-body').innerHTML =
    `<div class="info-section"><h3>Process Tree &amp; Kill Selector</h3>${treeHtml}</div>` + html;

  killTargetPid = d.pid;
  updateKillCount();
}

const row = (label, value) =>
  `<div class="info-row"><span class="info-label">${label}</span><span class="info-value">${value}</span></div>`;

const esc = s => s == null ? '' : String(s)
  .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

const el = id => document.getElementById(id);

// ── Kill modal ────────────────────────────────────────────────────────────────
window.selectScope = opt => {
  document.querySelectorAll('.kill-option').forEach(o => o.classList.remove('selected'));
  opt.classList.add('selected');
  killScope = opt.dataset.scope;
};

window.selectSig = btn => {
  document.querySelectorAll('.sig-btn').forEach(b => b.classList.remove('selected'));
  btn.classList.add('selected');
  killSignal = btn.dataset.sig;
};

function openModal() {
  if (!killTargetPid) return;
  const n = nodeMap.get(killTargetPid);
  el('modal-sub').textContent = `Target: ${n?.name ?? '?'} (PID ${killTargetPid})`;
  el('modal-overlay').classList.add('open');
}

window.closeModal = () => el('modal-overlay').classList.remove('open');

window.confirmKill = async () => {
  if (!killTargetPid) return;
  closeModal();
  try {
    const r = await fetch(`/api/process/${killTargetPid}/kill`, {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({scope: killScope, signal: killSignal}),
    });
    const data = await r.json();
    const killed = data.results.filter(r => r.ok).length;
    const failed = data.results.filter(r => !r.ok).length;
    showBanner(`${killSignal} sent to ${killed} process(es)${failed?` (${failed} failed)`:''}`, killed > 0);
    deselect();
  } catch(e) {
    showBanner('Kill failed: ' + e.message, false);
  }
};

function showBanner(msg, ok) {
  const b = document.createElement('div');
  b.style.cssText = `position:fixed;bottom:24px;left:50%;transform:translateX(-50%);
    background:var(--bg2);border:1px solid ${ok?'var(--green)':'var(--red)'};
    border-radius:8px;padding:12px 24px;font-size:13px;color:${ok?'var(--green)':'var(--red)'};
    z-index:9999;transition:opacity .4s;white-space:nowrap;`;
  b.textContent = msg;
  document.body.appendChild(b);
  setTimeout(() => { b.style.opacity='0'; setTimeout(()=>b.remove(),500); }, 3000);
}

// ── Event feed ────────────────────────────────────────────────────────────────
let feedPaused = false;
let feedCollapsed = false;
let totalEvents = 0;

const KIND_LABEL = { spawn: 'SPAWN', exit: 'EXIT', flag: 'FLAG', kill: 'KILL' };
const KIND_CLASS = { spawn: 'kind-spawn', exit: 'kind-exit', flag: 'kind-flag', kill: 'kind-kill' };

function pushEvent(ev) {
  if (feedPaused) return;
  totalEvents++;
  const scoreCol = ev.score >= 70 ? 'var(--red)' : ev.score >= 40 ? 'var(--orange)' : ev.score >= 15 ? 'var(--yellow)' : '';
  const scoreBadge = ev.score > 0
    ? `<span class="event-score" style="color:${scoreCol}">${ev.score}</span>` : '';

  const row = document.createElement('div');
  row.className = 'event-row';
  row.innerHTML = `
    <span class="event-ts">${esc(ev.ts)}</span>
    <span class="event-kind ${KIND_CLASS[ev.kind] || ''}">${KIND_LABEL[ev.kind] || ev.kind}</span>
    <span class="event-proc">${esc(ev.name)}</span>
    <span class="event-user">${esc(ev.user)}</span>
    <span class="event-detail">${esc(ev.detail)}</span>
    ${scoreBadge}
  `;
  row.title = `PID ${ev.pid} · ${ev.ts_full || ev.ts}`;

  const list = el('event-list');
  list.insertBefore(row, list.firstChild);

  // Trim to 300 visible rows
  while (list.children.length > 300) list.removeChild(list.lastChild);

  el('event-count').textContent = `${totalEvents} events`;
}

window.clearFeed = () => {
  el('event-list').innerHTML = '';
  totalEvents = 0;
  el('event-count').textContent = '0 events';
};

window.pauseFeed = () => {
  feedPaused = !feedPaused;
  const btn = el('btn-pause-feed');
  btn.textContent = feedPaused ? 'Resume' : 'Pause';
  btn.classList.toggle('active', feedPaused);
};

window.toggleFeed = () => {
  feedCollapsed = !feedCollapsed;
  el('event-feed').classList.toggle('collapsed', feedCollapsed);
  el('btn-toggle-feed').textContent = feedCollapsed ? '▼ Show' : '▲ Hide';
};

function adjustFeedRight() {
  const feed = el('event-feed');
  const inspector = el('inspector');
  if (inspector.classList.contains('open')) {
    feed.style.right = '380px';
  } else {
    feed.style.right = '0';
  }
}

// ── WebSocket ─────────────────────────────────────────────────────────────────
function connectWS() {
  const ws = new WebSocket(`ws://${location.host}/ws`);
  ws.onopen = () => {
    el('ws-status').textContent = '● LIVE';
    el('ws-status').className = 'connected';
  };
  ws.onmessage = e => { try { updateGraph(JSON.parse(e.data)); } catch {} };
  ws.onclose = () => {
    el('ws-status').textContent = '● DISCONNECTED';
    el('ws-status').className = 'disconnected';
    setTimeout(connectWS, 3000);
  };
  ws.onerror = () => ws.close();
}

// ── Feed resize ───────────────────────────────────────────────────────────────
function initFeedResize() {
  const handle = el('feed-resize-handle');
  const feed   = el('event-feed');
  let startY = 0, startH = 0;

  handle.addEventListener('mousedown', e => {
    if (feedCollapsed) return;
    e.preventDefault();
    startY = e.clientY;
    startH = feed.offsetHeight;
    handle.classList.add('dragging');
    document.body.style.cursor = 'ns-resize';
    document.body.style.userSelect = 'none';

    function onMove(e) {
      const delta = startY - e.clientY;   // drag up = positive delta = taller
      const newH = Math.max(80, Math.min(window.innerHeight * 0.8, startH + delta));
      feed.style.height = newH + 'px';
    }

    function onUp() {
      handle.classList.remove('dragging');
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
      document.removeEventListener('mousemove', onMove);
      document.removeEventListener('mouseup', onUp);
    }

    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  });
}

// ── Boot ──────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  initGraph();
  initFeedResize();
  connectWS();

  el('search').addEventListener('input', e => {
    searchQuery = e.target.value.trim().toLowerCase();
    applyFilters();
  });
  el('search').addEventListener('keydown', e => {
    if (e.key === 'Escape') { el('search').value=''; searchQuery=''; applyFilters(); }
  });

  el('btn-close-inspector').addEventListener('click', deselect);
  el('btn-kill').addEventListener('click', openModal);
  el('modal-overlay').addEventListener('click', e => {
    if (e.target === el('modal-overlay')) closeModal();
  });

  window.addEventListener('resize', () => {
    const wrap = el('graph-wrap');
    svgEl.attr('width', wrap.clientWidth).attr('height', wrap.clientHeight);
    simulation.force('center', d3.forceCenter(wrap.clientWidth/2, wrap.clientHeight/2));
    simulation.alpha(0.1).restart();
  });
});
