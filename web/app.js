(() => {
  "use strict";

  const state = {
    overview: null,
    machines: new Map(),
    alerts: [],
    packets: [],
    selectedId: null,
    selectedHistory: [],
    viewMode: "table", // "table" | "grid"
    activeLogTab: "alerts", // "alerts" | "packets"
    soundEnabled: false,
    serverOffsetSec: 0,
    audioCtx: null,
    lastRoomsKey: "",
  };

  const els = {
    sseDot: document.getElementById("sseDot"),
    sseStatusText: document.getElementById("sseStatusText"),
    sseClientsPill: document.getElementById("sseClientsPill"),
    serverUptimePill: document.getElementById("serverUptimePill"),
    qrModalBtn: document.getElementById("qrModalBtn"),
    settingsModalBtn: document.getElementById("settingsModalBtn"),
    soundToggleBtn: document.getElementById("soundToggleBtn"),
    qrModal: document.getElementById("qrModal"),
    qrIpSelect: document.getElementById("qrIpSelect"),
    qrCustomUrlWrap: document.getElementById("qrCustomUrlWrap"),
    qrCustomUrlInput: document.getElementById("qrCustomUrlInput"),
    qrModeSelect: document.getElementById("qrModeSelect"),
    qrSvgImage: document.getElementById("qrSvgImage"),
    qrTargetUrl: document.getElementById("qrTargetUrl"),
    settingsModal: document.getElementById("settingsModal"),
    webhookUrlInput: document.getElementById("webhookUrlInput"),
    webhookStatusText: document.getElementById("webhookStatusText"),
    saveWebhookBtn: document.getElementById("saveWebhookBtn"),
    testWebhookBtn: document.getElementById("testWebhookBtn"),
    offlineBanner: document.getElementById("offlineBanner"),
    offlineBannerText: document.getElementById("offlineBannerText"),
    filterOfflineBtn: document.getElementById("filterOfflineBtn"),

    kpiTotal: document.getElementById("kpiTotal"),
    kpiRooms: document.getElementById("kpiRooms"),
    kpiOnline: document.getElementById("kpiOnline"),
    kpiAvgLoad: document.getElementById("kpiAvgLoad"),
    kpiWarn: document.getElementById("kpiWarn"),
    kpiOffline: document.getElementById("kpiOffline"),
    kpiAlertsUnacked: document.getElementById("kpiAlertsUnacked"),
    kpiPackets: document.getElementById("kpiPackets"),
    kpiBytes: document.getElementById("kpiBytes"),

    visibleMachineCount: document.getElementById("visibleMachineCount"),
    searchInput: document.getElementById("searchInput"),
    roomFilter: document.getElementById("roomFilter"),
    statusFilter: document.getElementById("statusFilter"),
    viewTableBtn: document.getElementById("viewTableBtn"),
    viewGridBtn: document.getElementById("viewGridBtn"),
    machinesTableWrap: document.getElementById("machinesTableWrap"),
    machinesTableBody: document.getElementById("machinesTableBody"),
    machinesGridWrap: document.getElementById("machinesGridWrap"),
    machinesEmptyState: document.getElementById("machinesEmptyState"),

    detailTitle: document.getElementById("detailTitle"),
    detailSubtitle: document.getElementById("detailSubtitle"),
    detailBody: document.getElementById("detailBody"),

    tabAlertsBtn: document.getElementById("tabAlertsBtn"),
    tabPacketsBtn: document.getElementById("tabPacketsBtn"),
    alertBadge: document.getElementById("alertBadge"),
    ackAllBtn: document.getElementById("ackAllBtn"),
    alertsTab: document.getElementById("alertsTab"),
    packetsTab: document.getElementById("packetsTab"),
  };

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatTime(ts) {
    if (!ts) return "--:--:--";
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString("vi-VN", { hour12: false });
  }

  function formatDuration(sec) {
    const s = Math.max(0, Math.floor(sec || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const rem = s % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(h)}:${pad(m)}:${pad(rem)}`;
  }

  function formatRelative(ts) {
    if (!ts) return "Chưa rõ";
    const serverNow = Date.now() / 1000 + state.serverOffsetSec;
    const diff = Math.max(0, serverNow - ts);
    if (diff < 2) return "vừa xong";
    if (diff < 60) return `${diff.toFixed(0)}s trước`;
    const mins = Math.floor(diff / 60);
    if (mins < 60) return `${mins} phút trước`;
    const hrs = Math.floor(mins / 60);
    return `${hrs} giờ trước`;
  }

  function formatBytesKB(bytes) {
    const kb = (bytes || 0) / 1024;
    if (kb >= 1024) return `${(kb / 1024).toFixed(2)} MB`;
    return `${kb.toFixed(1)} KB`;
  }

  function barClass(pct, isOffline) {
    if (isOffline) return "fill-muted";
    if (pct >= 85) return "fill-high";
    if (pct >= 65) return "fill-warn";
    return "fill-ok";
  }

  function playAlertBeep() {
    if (!state.soundEnabled) return;
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      if (!state.audioCtx) state.audioCtx = new AudioCtx();
      const ctx = state.audioCtx;
      if (ctx.state === "suspended") ctx.resume();

      const now = ctx.currentTime;
      [880, 660].forEach((freq, idx) => {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = "triangle";
        osc.frequency.setValueAtTime(freq, now + idx * 0.14);
        gain.gain.setValueAtTime(0.08, now + idx * 0.14);
        gain.gain.exponentialRampToValueAtTime(0.001, now + idx * 0.14 + 0.13);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + idx * 0.14);
        osc.stop(now + idx * 0.14 + 0.13);
      });
    } catch (_e) {
      // Ignore audio errors if autoplay blocked
    }
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    if (ov.server_time) {
      state.serverOffsetSec = ov.server_time - Date.now() / 1000;
    }

    const listAll = Array.from(state.machines.values());
    const onlineLive = listAll.filter((m) => m.status === "ONLINE").length;
    const delayedLive = listAll.filter((m) => m.status === "DELAYED").length;
    const warnedLive = listAll.filter((m) => (m.warnings || []).length > 0 && m.status !== "OFFLINE").length;
    const offlineList = listAll.filter((m) => m.status === "OFFLINE");
    const unackedLive = state.alerts.filter((a) => !a.acknowledged).length;

    els.serverUptimePill.textContent = `Uptime: ${formatDuration(ov.uptime_sec)}`;
    if (els.sseClientsPill) {
      els.sseClientsPill.textContent = `Đang xem: ${ov.sse_clients ?? 1}`;
    }
    els.kpiTotal.textContent = String(listAll.length);
    els.kpiRooms.textContent = `${(ov.rooms || []).length} phòng lab`;
    els.kpiOnline.textContent = String(onlineLive);
    els.kpiAvgLoad.textContent = `CPU TB: ${ov.avg_cpu_percent}% • RAM TB: ${ov.avg_ram_percent}%`;
    els.kpiWarn.textContent = String(delayedLive + warnedLive);
    els.kpiOffline.textContent = String(offlineList.length);
    els.kpiAlertsUnacked.textContent = `${Math.max(unackedLive, ov.unacked_alerts || 0)} cảnh báo chưa xác nhận`;

    const st = ov.stats || {};
    els.kpiPackets.textContent = `${st.tcp_frames_rx || 0} / ${st.udp_packets_rx || 0}`;
    els.kpiBytes.textContent = `TCP ${formatBytesKB(st.tcp_bytes_rx)} • UDP ${formatBytesKB(st.udp_bytes_rx)}`;

    const badgeCount = Math.max(unackedLive, ov.unacked_alerts || 0);
    if (badgeCount > 0) {
      els.alertBadge.textContent = String(badgeCount);
      els.alertBadge.classList.remove("hidden");
    } else {
      els.alertBadge.classList.add("hidden");
    }

    // Update room filter options only when rooms list actually changes
    const rooms = ov.rooms || [];
    const roomsKey = rooms.join("|");
    if (roomsKey !== state.lastRoomsKey) {
      state.lastRoomsKey = roomsKey;
      const currentRoom = els.roomFilter.value;
      const options = ['<option value="ALL">Tất cả phòng</option>']
        .concat(rooms.map((r) => `<option value="${esc(r)}">${esc(r)}</option>`));
      els.roomFilter.innerHTML = options.join("");
      els.roomFilter.value = rooms.includes(currentRoom) ? currentRoom : "ALL";
    }

    // Offline banner
    if (offlineList.length > 0) {
      const names = offlineList.slice(0, 6).map((m) => `${m.machine_id} (${m.lab_room})`).join(", ");
      const extra = offlineList.length > 6 ? ` và ${offlineList.length - 6} máy khác` : "";
      els.offlineBannerText.textContent = `${offlineList.length} máy trạm đang mất kết nối: ${names}${extra}`;
      els.offlineBanner.classList.remove("hidden");
    } else {
      els.offlineBanner.classList.add("hidden");
    }
  }

  function filteredMachines() {
    const query = els.searchInput.value.trim().toLowerCase();
    const room = els.roomFilter.value;
    const status = els.statusFilter.value;

    const list = Array.from(state.machines.values()).filter((m) => {
      if (room !== "ALL" && m.lab_room !== room) return false;
      if (status === "WARN") {
        if (!m.warnings || m.warnings.length === 0) return false;
      } else if (status !== "ALL" && m.status !== status) {
        return false;
      }
      if (query) {
        const hay = `${m.machine_id} ${m.hostname} ${m.ip_address} ${m.lab_room} ${m.os_info}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    const rank = { OFFLINE: 0, DELAYED: 1, ONLINE: 2 };
    list.sort((a, b) => {
      const ra = rank[a.status] ?? 3;
      const rb = rank[b.status] ?? 3;
      if (ra !== rb) return ra - rb;
      return a.machine_id.localeCompare(b.machine_id);
    });
    return list;
  }

  function metricBarHtml(label, pct, subText, isOffline) {
    const val = Number(pct || 0).toFixed(1);
    const width = Math.min(100, Math.max(0, Number(pct || 0)));
    return `
      <div class="metric-cell">
        <div class="metric-val tabular">
          <span>${val}%</span>
          <span class="muted">${esc(subText)}</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill ${barClass(pct, isOffline)}" style="width:${width}%"></div>
        </div>
      </div>
    `;
  }

  function renderMachines() {
    const list = filteredMachines();
    els.visibleMachineCount.textContent = `${list.length} máy`;

    if (list.length === 0) {
      els.machinesEmptyState.classList.remove("hidden");
      els.machinesTableWrap.classList.add("hidden");
      els.machinesGridWrap.classList.add("hidden");
      return;
    }

    els.machinesEmptyState.classList.add("hidden");

    if (state.viewMode === "table") {
      els.machinesTableWrap.classList.remove("hidden");
      els.machinesGridWrap.classList.add("hidden");

      els.machinesTableBody.innerHTML = list.map((m) => {
        const isOffline = m.status === "OFFLINE";
        const isSelected = m.machine_id === state.selectedId;
        const warnings = (m.warnings || []).map((w) => `<span class="warn-chip">${esc(w)}</span>`).join(" ");
        const tcpDot = m.connection_state === "CONNECTED" ? "dot-ok" : "dot-err";
        const rttText = m.udp_rtt_ms != null ? `${m.udp_rtt_ms}ms` : "--";

        return `
          <tr class="machine-row ${isSelected ? "selected" : ""} ${isOffline ? "is-offline" : ""}" data-id="${esc(m.machine_id)}">
            <td>
              <div class="machine-name">
                <span class="dot ${tcpDot}" title="TCP ${esc(m.connection_state)}"></span>
                <span>${esc(m.machine_id)}</span>
                <span class="room-tag">${esc(m.lab_room)}</span>
              </div>
              <div class="muted mono">${esc(m.ip_address)} &bull; ${esc(m.os_info)}</div>
            </td>
            <td>
              <span class="status-badge status-${esc(m.status)}">${esc(m.status)}</span>
              <div>${warnings}</div>
            </td>
            <td>${metricBarHtml("CPU", m.cpu_percent, `${m.cpu_cores || 0}c`, isOffline)}</td>
            <td>${metricBarHtml("RAM", m.ram_percent, `${m.ram_used_gb || 0}/${m.ram_total_gb || 0}G`, isOffline)}</td>
            <td>${metricBarHtml("Disk", m.disk_percent, `${m.disk_used_gb || 0}/${m.disk_total_gb || 0}G`, isOffline)}</td>
            <td class="mono tabular">
              <div>seq #${m.udp_last_seq || 0}</div>
              <div class="muted">RTT: ${rttText} &bull; mất: ${m.udp_packets_lost || 0}</div>
            </td>
            <td class="tabular">
              <div>${formatTime(m.last_seen_at)}</div>
              <div class="muted" data-rel-ts="${m.last_seen_at || 0}">${formatRelative(m.last_seen_at)}</div>
            </td>
            <td>
              <button type="button" class="btn-icon delete-machine-btn" data-del-id="${esc(m.machine_id)}" title="Xóa máy khỏi danh sách">&#10005;</button>
            </td>
          </tr>
        `;
      }).join("");
    } else {
      els.machinesTableWrap.classList.add("hidden");
      els.machinesGridWrap.classList.remove("hidden");

      els.machinesGridWrap.innerHTML = list.map((m) => {
        const isOffline = m.status === "OFFLINE";
        const isSelected = m.machine_id === state.selectedId;
        return `
          <div class="machine-card ${isSelected ? "selected" : ""} ${isOffline ? "is-offline" : ""}" data-id="${esc(m.machine_id)}">
            <div class="card-head">
              <div>
                <div class="machine-name">${esc(m.machine_id)}</div>
                <div class="muted mono">${esc(m.lab_room)} &bull; ${esc(m.ip_address)}</div>
              </div>
              <span class="status-badge status-${esc(m.status)}">${esc(m.status)}</span>
            </div>
            <div>
              <div class="muted">CPU</div>
              ${metricBarHtml("CPU", m.cpu_percent, `${m.cpu_cores || 0} cores`, isOffline)}
            </div>
            <div>
              <div class="muted">RAM</div>
              ${metricBarHtml("RAM", m.ram_percent, `${m.ram_used_gb || 0}/${m.ram_total_gb || 0} GB`, isOffline)}
            </div>
            <div>
              <div class="muted">Ổ đĩa</div>
              ${metricBarHtml("Disk", m.disk_percent, `${m.disk_used_gb || 0}/${m.disk_total_gb || 0} GB`, isOffline)}
            </div>
            <div class="muted tabular" style="display:flex;justify-content:space-between;">
              <span>HB #${m.udp_last_seq || 0}</span>
              <span data-rel-ts="${m.last_seen_at || 0}">${formatRelative(m.last_seen_at)}</span>
            </div>
          </div>
        `;
      }).join("");
    }
  }

  function buildHistorySvg(history) {
    if (!history || history.length < 2) {
      return '<div class="empty-state small">Đang thu thập thêm mẫu lịch sử TCP để vẽ biểu đồ...</div>';
    }
    const w = 420;
    const h = 132;
    const padL = 30;
    const padR = 8;
    const padT = 10;
    const padB = 18;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const baseY = padT + plotH;

    const coords = (key) =>
      history.map((pt, idx) => {
        const x = padL + (idx / Math.max(1, history.length - 1)) * plotW;
        const val = Math.min(100, Math.max(0, Number(pt[key] || 0)));
        const y = padT + plotH - (val / 100) * plotH;
        return [x.toFixed(1), y.toFixed(1)];
      });

    const toPoints = (arr) => arr.map(([x, y]) => `${x},${y}`).join(" ");
    const toArea = (arr) => {
      if (!arr.length) return "";
      const firstX = arr[0][0];
      const lastX = arr[arr.length - 1][0];
      return `${firstX},${baseY} ${toPoints(arr)} ${lastX},${baseY}`;
    };

    const cpuPts = coords("cpu_percent");
    const ramPts = coords("ram_percent");
    const diskPts = coords("disk_percent");

    const gridLines = [0, 50, 100]
      .map((v) => {
        const y = padT + plotH - (v / 100) * plotH;
        return `
          <line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="rgba(255,255,255,0.09)" stroke-dasharray="3 3" />
          <text x="2" y="${y + 3}" fill="#98abc4" font-size="9">${v}%</text>
        `;
      })
      .join("");

    return `
      <svg viewBox="0 0 ${w} ${h}" width="100%" height="136" aria-label="Biểu đồ CPU RAM Disk">
        <defs>
          <linearGradient id="gradCpu" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.35" />
            <stop offset="100%" stop-color="#38bdf8" stop-opacity="0.0" />
          </linearGradient>
          <linearGradient id="gradRam" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#c084fc" stop-opacity="0.28" />
            <stop offset="100%" stop-color="#c084fc" stop-opacity="0.0" />
          </linearGradient>
        </defs>
        ${gridLines}
        <polygon fill="url(#gradRam)" points="${toArea(ramPts)}" />
        <polygon fill="url(#gradCpu)" points="${toArea(cpuPts)}" />
        <polyline fill="none" stroke="#34d399" stroke-width="1.6" stroke-dasharray="4 3" points="${toPoints(diskPts)}" />
        <polyline fill="none" stroke="#c084fc" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" points="${toPoints(ramPts)}" />
        <polyline fill="none" stroke="#38bdf8" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" points="${toPoints(cpuPts)}" />
      </svg>
    `;
  }

  function renderDetail() {
    if (!state.selectedId || !state.machines.has(state.selectedId)) {
      els.detailTitle.textContent = "Chi tiết máy trạm";
      els.detailSubtitle.textContent = "Chọn một máy để xem biểu đồ";
      els.detailBody.innerHTML =
        '<div class="empty-state small">Nhấp vào một máy trạm trong danh sách để theo dõi biểu đồ CPU/RAM/Disk và phân vùng ổ đĩa.</div>';
      return;
    }

    const m = state.machines.get(state.selectedId);
    els.detailTitle.textContent = `${m.machine_id} (${m.lab_room})`;
    els.detailSubtitle.textContent = `${m.ip_address} • ${m.status}`;

    const partitions = (m.disk_partitions || []).length
      ? m.disk_partitions
          .map(
            (p) => `
          <div class="part-row">
            <div class="metric-val mono">
              <span>${esc(p.mount)} (${esc(p.fstype)})</span>
              <span>${p.used_gb}/${p.total_gb} GB (${p.percent}%)</span>
            </div>
            <div class="bar-track">
              <div class="bar-fill ${barClass(p.percent, m.status === "OFFLINE")}" style="width:${Math.min(100, p.percent)}%"></div>
            </div>
          </div>`
          )
          .join("")
      : '<div class="muted">Không có thông tin phân vùng chi tiết.</div>';

    els.detailBody.innerHTML = `
      <div class="spec-grid">
        <div class="spec-item">
          <div class="spec-label">Hệ điều hành / Backend</div>
          <div class="spec-val">${esc(m.os_info)} (${esc(m.collector_backend)})</div>
        </div>
        <div class="spec-item">
          <div class="spec-label">Kết nối TCP / UDP</div>
          <div class="spec-val mono">${esc(m.connection_state)} &bull; TCP ${m.tcp_packets_received} / UDP ${m.udp_packets_received}</div>
        </div>
        <div class="spec-item">
          <div class="spec-label">Lưu lượng mạng máy trạm</div>
          <div class="spec-val mono tabular">TX ${m.net_sent_kbps || 0} kbps &bull; RX ${m.net_recv_kbps || 0} kbps</div>
        </div>
        <div class="spec-item">
          <div class="spec-label">Uptime máy trạm / Tiến trình</div>
          <div class="spec-val tabular">${formatDuration(m.uptime_sec)} &bull; ${m.process_count || 0} procs</div>
        </div>
      </div>

      <div class="chart-box">
        <div class="chart-header">
          <strong>Lịch sử hiệu năng (${state.selectedHistory.length} mẫu)</strong>
          <div class="legend">
            <span><i class="swatch" style="background:#38bdf8"></i>CPU</span>
            <span><i class="swatch" style="background:#c084fc"></i>RAM</span>
            <span><i class="swatch" style="background:#34d399"></i>Disk</span>
          </div>
        </div>
        ${buildHistorySvg(state.selectedHistory)}
      </div>

      <div class="partitions-list">
        <div class="muted" style="font-weight:600;">Phân vùng ổ đĩa</div>
        ${partitions}
      </div>
    `;
  }

  function renderAlerts() {
    if (!state.alerts.length) {
      els.alertsTab.innerHTML = '<div class="empty-state small">Chưa có cảnh báo nào.</div>';
      return;
    }
    els.alertsTab.innerHTML = state.alerts
      .slice(0, 60)
      .map((a) => {
        const ackCls = a.acknowledged ? "alert-acked" : "";
        return `
          <div class="alert-item alert-${esc(a.severity)} ${ackCls}">
            <div class="alert-top">
              <span class="mono"><strong>[${esc(a.category)}]</strong> ${esc(a.machine_id)} (${esc(a.lab_room)})</span>
              <span class="muted tabular">${formatTime(a.ts)}</span>
            </div>
            <div class="alert-msg">${esc(a.message)}</div>
          </div>
        `;
      })
      .join("");
  }

  function renderPackets() {
    if (!state.packets.length) {
      els.packetsTab.innerHTML = '<div class="empty-state small">Chưa ghi nhận gói tin TCP/UDP nào.</div>';
      return;
    }
    els.packetsTab.innerHTML = state.packets
      .slice(0, 80)
      .map(
        (p) => `
        <div class="pkt-item mono">
          <span class="muted tabular">${formatTime(p.ts)}</span>
          <span class="proto-badge proto-${esc(p.transport)}">${esc(p.transport)}</span>
          <span title="${esc(p.direction)}">${esc(p.direction)} ${esc(p.msg_type)}</span>
          <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${esc(p.summary)}">
            <strong>${esc(p.machine_id)}</strong> ${esc(p.summary)}
          </span>
          <span class="muted tabular" style="text-align:right;">${p.size_bytes}B</span>
        </div>`
      )
      .join("");
  }

  async function selectMachine(machineId) {
    state.selectedId = machineId;
    renderMachines();
    try {
      const resp = await fetch(`/api/machines/${encodeURIComponent(machineId)}/history?limit=90`);
      if (resp.ok) {
        const data = await resp.json();
        if (state.selectedId === machineId) {
          state.selectedHistory = data.history || [];
        }
      }
    } catch (_e) {
      // ignore transient error
    }
    renderDetail();
  }

  async function deleteMachine(machineId) {
    try {
      const resp = await fetch(`/api/machines/${encodeURIComponent(machineId)}`, { method: "DELETE" });
      if (resp.ok) {
        state.machines.delete(machineId);
        if (state.selectedId === machineId) {
          state.selectedId = null;
          state.selectedHistory = [];
        }
        renderMachines();
        renderDetail();
      }
    } catch (_e) {
      // ignore
    }
  }

  function connectSSE() {
    const source = new EventSource("/api/events");

    source.addEventListener("open", () => {
      els.sseDot.className = "dot dot-ok";
      els.sseStatusText.textContent = "Realtime SSE: Kết nối";
    });

    source.addEventListener("error", () => {
      els.sseDot.className = "dot dot-warn";
      els.sseStatusText.textContent = "Đang kết nối lại...";
    });

    source.addEventListener("init", (ev) => {
      const payload = JSON.parse(ev.data);
      state.overview = payload.overview;
      state.machines.clear();
      (payload.machines || []).forEach((m) => state.machines.set(m.machine_id, m));
      state.alerts = payload.alerts || [];
      state.packets = payload.packets || [];

      if (!state.selectedId && payload.machines && payload.machines.length > 0) {
        selectMachine(payload.machines[0].machine_id);
      }

      renderOverview();
      renderMachines();
      renderDetail();
      renderAlerts();
      renderPackets();
    });

    source.addEventListener("overview", (ev) => {
      state.overview = JSON.parse(ev.data);
      renderOverview();
    });

    source.addEventListener("machine_update", (ev) => {
      const m = JSON.parse(ev.data);
      state.machines.set(m.machine_id, m);

      if (!state.selectedId) {
        selectMachine(m.machine_id);
      } else if (state.selectedId === m.machine_id) {
        if (m.last_metrics_at) {
          const last = state.selectedHistory[state.selectedHistory.length - 1];
          if (!last || Math.abs(m.last_metrics_at - last.ts) > 0.2) {
            state.selectedHistory.push({
              ts: m.last_metrics_at,
              cpu_percent: m.cpu_percent,
              ram_percent: m.ram_percent,
              disk_percent: m.disk_percent,
            });
            if (state.selectedHistory.length > 90) state.selectedHistory.shift();
          }
        }
        renderDetail();
      }

      renderMachines();
      renderOverview();
    });

    source.addEventListener("machine_removed", (ev) => {
      const { machine_id } = JSON.parse(ev.data);
      state.machines.delete(machine_id);
      if (state.selectedId === machine_id) {
        state.selectedId = null;
        state.selectedHistory = [];
      }
      renderMachines();
      renderDetail();
      renderOverview();
    });

    source.addEventListener("alert", (ev) => {
      const alert = JSON.parse(ev.data);
      state.alerts.unshift(alert);
      if (state.alerts.length > 100) state.alerts.pop();
      if (state.overview && !alert.acknowledged) {
        state.overview.unacked_alerts = (state.overview.unacked_alerts || 0) + 1;
      }
      if (alert.category === "OFFLINE") {
        playAlertBeep();
      }
      renderAlerts();
      renderOverview();
    });

    source.addEventListener("alerts_acknowledged", (ev) => {
      const { alert_id } = JSON.parse(ev.data);
      state.alerts.forEach((a) => {
        if (!alert_id || a.id === alert_id) a.acknowledged = true;
      });
      if (state.overview) {
        state.overview.unacked_alerts = state.alerts.filter((a) => !a.acknowledged).length;
      }
      renderAlerts();
      renderOverview();
    });

    source.addEventListener("packet", (ev) => {
      const pkt = JSON.parse(ev.data);
      state.packets.unshift(pkt);
      if (state.packets.length > 100) state.packets.pop();
      if (state.activeLogTab === "packets") {
        renderPackets();
      }
    });
  }

  // Event bindings
  els.searchInput.addEventListener("input", renderMachines);
  els.roomFilter.addEventListener("change", renderMachines);
  els.statusFilter.addEventListener("change", renderMachines);

  els.filterOfflineBtn.addEventListener("click", () => {
    els.statusFilter.value = "OFFLINE";
    renderMachines();
  });

  els.viewTableBtn.addEventListener("click", () => {
    state.viewMode = "table";
    els.viewTableBtn.classList.add("active");
    els.viewGridBtn.classList.remove("active");
    renderMachines();
  });

  els.viewGridBtn.addEventListener("click", () => {
    state.viewMode = "grid";
    els.viewGridBtn.classList.add("active");
    els.viewTableBtn.classList.remove("active");
    renderMachines();
  });

  els.tabAlertsBtn.addEventListener("click", () => {
    state.activeLogTab = "alerts";
    els.tabAlertsBtn.classList.add("active");
    els.tabPacketsBtn.classList.remove("active");
    els.alertsTab.classList.remove("hidden");
    els.packetsTab.classList.add("hidden");
    renderAlerts();
  });

  els.tabPacketsBtn.addEventListener("click", () => {
    state.activeLogTab = "packets";
    els.tabPacketsBtn.classList.add("active");
    els.tabAlertsBtn.classList.remove("active");
    els.packetsTab.classList.remove("hidden");
    els.alertsTab.classList.add("hidden");
    renderPackets();
  });

  els.ackAllBtn.addEventListener("click", async () => {
    await fetch("/api/alerts/ack", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
  });

  els.soundToggleBtn.addEventListener("click", () => {
    state.soundEnabled = !state.soundEnabled;
    els.soundToggleBtn.textContent = `Âm thanh cảnh báo: ${state.soundEnabled ? "BẬT" : "TẮT"}`;
    if (state.soundEnabled) playAlertBeep();
  });

  function updateQrPreview() {
    const selected = els.qrIpSelect.value;
    let baseOrigin = window.location.origin;
    if (selected === "CUSTOM") {
      els.qrCustomUrlWrap?.classList.remove("hidden");
      const raw = (els.qrCustomUrlInput?.value || "").trim().replace(/\/+$/, "");
      baseOrigin = raw ? (/^https?:\/\//i.test(raw) ? raw : `https://${raw}`) : window.location.origin;
    } else {
      els.qrCustomUrlWrap?.classList.add("hidden");
      if (selected) baseOrigin = selected.replace(/\/+$/, "");
    }
    const path = els.qrModeSelect.value || "/test";
    const targetUrl = `${baseOrigin}${path}`;
    els.qrTargetUrl.textContent = targetUrl;
    els.qrSvgImage.src = `/api/qr.svg?data=${encodeURIComponent(targetUrl)}`;
  }

  async function openQrModal() {
    els.qrModal.classList.remove("hidden");
    try {
      const resp = await fetch("/api/network-info");
      if (resp.ok) {
        const info = await resp.json();
        const options = [];
        const port = info.http_port || window.location.port;
        const portSuffix = port ? `:${port}` : "";
        const detectedPublic = (info.public_url || "").trim().replace(/\/+$/, "");
        const browserPublic =
          window.location.protocol === "https:" ||
          !["127.0.0.1", "localhost", "::1"].includes(window.location.hostname)
            ? window.location.origin
            : "";
        const publicOrigin = detectedPublic || browserPublic;

        if (publicOrigin) {
          options.push({ value: publicOrigin, label: `Link Public / Cloud (${publicOrigin})` });
          if (els.qrCustomUrlInput && !els.qrCustomUrlInput.value) {
            els.qrCustomUrlInput.value = publicOrigin;
          }
        }
        const ips = info.lan_ips && info.lan_ips.length ? info.lan_ips : [window.location.hostname || "127.0.0.1"];
        ips.forEach((ip) => {
          const origin = `http://${ip}${portSuffix}`;
          if (origin !== publicOrigin) {
            options.push({ value: origin, label: `LAN Wi-Fi: ${origin}` });
          }
        });
        options.push({ value: "CUSTOM", label: "Nhập tay link Public (ngrok / Render / Cloud)..." });

        els.qrIpSelect.innerHTML = options
          .map((opt) => `<option value="${esc(opt.value)}">${esc(opt.label)}</option>`)
          .join("");
      }
    } catch (_e) {
      // fallback
    }
    updateQrPreview();
  }

  async function openSettingsModal() {
    els.settingsModal.classList.remove("hidden");
    try {
      const resp = await fetch("/api/network-info");
      if (resp.ok) {
        const info = await resp.json();
        const wh = info.webhook || {};
        els.webhookUrlInput.value = wh.webhook_url || "";
        els.webhookStatusText.textContent = wh.enabled
          ? `Trạng thái: Đã bật • Đã gửi: ${wh.sent_count || 0} • ${wh.last_status || ""}`
          : `Trạng thái: ${wh.last_status || "Chưa cấu hình"}`;
      }
    } catch (_e) {
      // ignore
    }
  }

  async function saveWebhook(sendTest) {
    const url = els.webhookUrlInput.value.trim();
    try {
      const resp = await fetch("/api/settings/webhook", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ webhook_url: url, test: Boolean(sendTest) }),
      });
      if (resp.ok) {
        const data = await resp.json();
        const wh = data.webhook || {};
        els.webhookStatusText.textContent = wh.enabled
          ? `Đã lưu • Đang bật${sendTest ? " (đã đưa tin thử vào hàng đợi gửi)" : ""}`
          : "Đã tắt Webhook cảnh báo ngoài giờ.";
      }
    } catch (_e) {
      els.webhookStatusText.textContent = "Lỗi kết nối khi lưu Webhook.";
    }
  }

  if (els.qrModalBtn) els.qrModalBtn.addEventListener("click", openQrModal);
  if (els.qrIpSelect) els.qrIpSelect.addEventListener("change", updateQrPreview);
  if (els.qrCustomUrlInput) els.qrCustomUrlInput.addEventListener("input", updateQrPreview);
  if (els.qrModeSelect) els.qrModeSelect.addEventListener("change", updateQrPreview);
  if (els.settingsModalBtn) els.settingsModalBtn.addEventListener("click", openSettingsModal);
  if (els.saveWebhookBtn) els.saveWebhookBtn.addEventListener("click", () => saveWebhook(false));
  if (els.testWebhookBtn) els.testWebhookBtn.addEventListener("click", () => saveWebhook(true));

  document.querySelectorAll(".close-modal-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.getAttribute("data-close");
      if (id) document.getElementById(id)?.classList.add("hidden");
    });
  });

  document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
    backdrop.addEventListener("click", (ev) => {
      if (ev.target === backdrop) backdrop.classList.add("hidden");
    });
  });

  document.addEventListener("click", (ev) => {
    const delBtn = ev.target.closest(".delete-machine-btn");
    if (delBtn) {
      ev.stopPropagation();
      const id = delBtn.getAttribute("data-del-id");
      if (id) deleteMachine(id);
      return;
    }
    const row = ev.target.closest("[data-id]");
    if (row) {
      const id = row.getAttribute("data-id");
      if (id) selectMachine(id);
    }
  });

  // Update relative timestamps smoothly every second
  setInterval(() => {
    document.querySelectorAll("[data-rel-ts]").forEach((node) => {
      const ts = Number(node.getAttribute("data-rel-ts") || "0");
      node.textContent = formatRelative(ts);
    });
  }, 1000);

  connectSSE();
})();
