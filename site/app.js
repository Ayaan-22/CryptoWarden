"use strict";

const FALLBACK_RELEASES = {
  version: "3.1.0",
  released_at: "2026-12-01",
  artifacts: [
    {
      id: "windows-exe",
      name: "CryptoWarden Desktop App",
      filename: "CryptoWarden.exe",
      platform: "Windows 10 / 11 (x64)",
      badge: "Recommended",
      description:
        "Standalone Windows executable with dedicated app window, native system tray controller, and embedded console.",
      url: "https://github.com/Ayaan-22/CryptoWarden/releases/download/v3.1.0/CryptoWarden.exe",
      size_bytes: 11496659,
      sha256:
        "5035f1e211fa3bbe4b2e290659f7bf7647371376d484eea36fb7e2c76a152287",
    },
    {
      id: "python-wheel",
      name: "Python Wheel Package",
      filename: "cryptowarden-3.1.0-py3-none-any.whl",
      platform: "Python 3.11+ (Windows / Linux)",
      badge: "CLI & Console",
      description:
        "Built wheel distribution for pip/venv environments with bundled offline console assets.",
      url: "https://github.com/Ayaan-22/CryptoWarden/releases/download/v3.1.0/cryptowarden-3.1.0-py3-none-any.whl",
      size_bytes: 68885,
      sha256:
        "40c10ff17eaff1f31aabe6a573f39b9afc26c2fd9c3d3ff472a59c050ede1f3d",
    },
    {
      id: "source-tarball",
      name: "Source Distribution",
      filename: "cryptowarden-3.1.0.tar.gz",
      platform: "Cross-platform Source",
      badge: "Source",
      description:
        "Complete source archive including backend, dashboard, simulator, and tests.",
      url: "https://github.com/Ayaan-22/CryptoWarden/releases/download/v3.1.0/cryptowarden-3.1.0.tar.gz",
      size_bytes: 710516,
      sha256:
        "8a4c25710dbaa8d4456eb74c88b22c8f57cefc65b956a4fcac47a47036ee8a7d",
    },
  ],
};

const SHOTS = {
  overview: {
    src: "./assets/console-desktop.png",
    alt: "CryptoWarden 3.1 desktop console overview",
    caption:
      "Overview: analyzed event rate, canary health, open incidents, and evidence-led review queue.",
  },
  management: {
    src: "./assets/console-management-desktop.png",
    alt: "CryptoWarden 3.1 settings and policy management",
    caption:
      "Settings & control: pause/resume collectors, edit protected directories, and review policy diffs.",
  },
};

const COMMANDS = {
  windows: `# Launch the desktop app (engine + app window + system tray)
.\\CryptoWarden.exe

# Run in isolated demonstration mode with sample incidents
.\\CryptoWarden.exe app --demo

# Create Windows Desktop & Start Menu shortcuts
.venv\\Scripts\\python tools\\create_shortcut.py`,
  verify: `# Verify SHA-256 of CryptoWarden.exe in PowerShell
Get-FileHash .\\CryptoWarden.exe -Algorithm SHA256

# Expected digest:
# 5035F1E211FA3BBE4B2E290659F7BF7647371376D484EEA36FB7E2C76A152287`,
  python: `# Install wheel into a clean virtual environment
python -m venv .venv
.venv\\Scripts\\python -m pip install cryptowarden-3.1.0-py3-none-any.whl

# Launch the desktop app window
.venv\\Scripts\\python -m src.main app`,
};

const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => (el.hidden = true), 2800);
}

function formatBytes(bytes) {
  return bytes >= 1024 * 1024
    ? (bytes / (1024 * 1024)).toFixed(2) + " MB"
    : (bytes / 1024).toFixed(1) + " KB";
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`Copied ${label}`);
  } catch {
    showToast("Copy unavailable — select text manually");
  }
}

/* Live interactive tripwire simulator */
const simFeed = $("simFeed");
const simBadge = $("simBadge");
const simScore = $("simScore");
let simTimer = null;

function nowTime() {
  return new Date().toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function pushFeed(tag, text, kind = "") {
  const row = document.createElement("div");
  row.className = "feed-line" + (kind ? " " + kind : "");
  const ts = document.createElement("span");
  ts.className = "feed-ts";
  ts.textContent = nowTime();
  const tg = document.createElement("span");
  tg.className = "feed-tag";
  tg.textContent = tag;
  const msg = document.createElement("span");
  msg.textContent = text;
  row.append(ts, tg, msg);
  simFeed.prepend(row);
  while (simFeed.children.length > 7) simFeed.lastChild.remove();
}

function resetSim() {
  simFeed.replaceChildren();
  simBadge.className = "sim-badge ok";
  simBadge.textContent = "HEALTHY · ALERT_ONLY";
  simScore.textContent = "0 / 100";
  pushFeed("WATCH", "Documents\\.cw-canary-9f2a verified (sha256 ok)");
  pushFeed("WRITE", "Desktop\\notes.txt · entropy 3.84 (normal)");
  pushFeed("READY", "Loopback console listening on 127.0.0.1:8001");
}

const NOISE_EVENTS = [
  ["WRITE", "Documents\\budget_2026.xlsx · entropy 4.12 (normal)"],
  ["CREATE", "Pictures\\export_04.png · entropy 7.04 (media)"],
  ["CANARY", "Periodic canary check: 9/9 intact"],
  ["WRITE", "Desktop\\draft.md · entropy 3.45 (normal)"],
];
let noiseIdx = 0;

function startNoiseLoop() {
  clearInterval(simTimer);
  simTimer = setInterval(() => {
    const [tag, msg] = NOISE_EVENTS[noiseIdx % NOISE_EVENTS.length];
    noiseIdx += 1;
    pushFeed(tag, msg);
  }, 3400);
}

$("btnTripCanary").addEventListener("click", () => {
  simBadge.className = "sim-badge crit";
  simBadge.textContent = "CRITICAL · CANARY TRIP";
  simScore.textContent = "100 / 100";
  pushFeed("CANARY", "Documents\\.cw-canary-9f2a hash mismatch!", "alert");
  setTimeout(() => {
    pushFeed(
      "STORE",
      "Incident #INC-1043 saved to incidents.sqlite3 (alert_only)",
      "alert",
    );
  }, 220);
});

$("btnMassRename").addEventListener("click", () => {
  simBadge.className = "sim-badge crit";
  simBadge.textContent = "HIGH · BURST DETECTED";
  simScore.textContent = "85 / 100";
  pushFeed("RENAME", "8 files renamed to *.enc in 1.4s (+35 +25)", "warn");
  setTimeout(() => {
    pushFeed(
      "ENTROPY",
      "Entropy delta +2.14 across sequence (+20) · Score 85",
      "alert",
    );
  }, 250);
});

$("btnResetSim").addEventListener("click", resetSim);

/* Screenshot switcher */
document.querySelectorAll("[data-shot]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.dataset.shot;
    const item = SHOTS[key];
    if (!item) return;
    document.querySelectorAll("[data-shot]").forEach((b) => {
      b.classList.toggle("active", b.dataset.shot === key);
    });
    $("shotImg").src = item.src;
    $("shotImg").alt = item.alt;
    $("shotCaption").textContent = item.caption;
  });
});

/* Command tabs */
function setCommandTab(name) {
  document.querySelectorAll("[data-cmd]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.cmd === name);
  });
  $("cmdBlock").textContent = COMMANDS[name] || COMMANDS.windows;
}

document.querySelectorAll("[data-cmd]").forEach((btn) => {
  btn.addEventListener("click", () => setCommandTab(btn.dataset.cmd));
});
$("copyCmdBtn").addEventListener("click", () =>
  copyText($("cmdBlock").textContent, "snippet"),
);

/* Downloads renderer */
function renderDownloads(data) {
  $("navVersion").textContent = "v" + data.version;
  $("releaseVersionLabel").textContent = data.version;

  const win =
    data.artifacts.find((a) => a.id === "windows-exe") || data.artifacts[0];
  const others = data.artifacts.filter((a) => a.id !== win.id);
  $("heroDownload").href = win.url;

  const container = $("downloadContainer");
  container.replaceChildren();
  const layout = document.createElement("div");
  layout.className = "dl-layout";

  // Primary Windows card
  const primary = document.createElement("div");
  primary.className = "dl-primary";

  const top = document.createElement("div");
  top.className = "dl-top";
  const h3 = document.createElement("h3");
  h3.textContent = win.name;
  const tag = document.createElement("span");
  tag.className = "ver-tag";
  tag.textContent = win.badge;
  top.append(h3, tag);

  const meta = document.createElement("div");
  meta.className = "dl-meta";
  meta.textContent = `${win.filename} · ${win.platform} · ${formatBytes(win.size_bytes)}`;

  const desc = document.createElement("p");
  desc.style.color = "var(--text-2)";
  desc.style.margin = "0 0 1rem";
  desc.textContent = win.description;

  const hashStrip = document.createElement("div");
  hashStrip.className = "hash-strip";
  const hashSpan = document.createElement("span");
  hashSpan.textContent = `SHA-256: ${win.sha256}`;
  const copyHash = document.createElement("button");
  copyHash.type = "button";
  copyHash.className = "btn btn-ghost btn-xs";
  copyHash.textContent = "Copy";
  copyHash.addEventListener("click", () =>
    copyText(win.sha256, `${win.filename} SHA-256`),
  );
  hashStrip.append(hashSpan, copyHash);

  const dlBtn = document.createElement("a");
  dlBtn.href = win.url;
  dlBtn.setAttribute("download", win.filename);
  dlBtn.className = "btn btn-primary";
  dlBtn.style.width = "100%";
  dlBtn.textContent = `Download ${win.filename} (${formatBytes(win.size_bytes)})`;

  primary.append(top, meta, desc, hashStrip, dlBtn);

  // Secondary packages list
  const tableWrap = document.createElement("div");
  tableWrap.className = "dl-table-wrap";
  others.forEach((item) => {
    const row = document.createElement("div");
    row.className = "dl-row";

    const rHead = document.createElement("div");
    rHead.className = "dl-row-head";
    const strong = document.createElement("strong");
    strong.textContent = item.name;
    const size = document.createElement("span");
    size.className = "dl-meta";
    size.style.margin = "0";
    size.textContent = `${formatBytes(item.size_bytes)} · ${item.platform}`;
    rHead.append(strong, size);

    const p = document.createElement("p");
    p.textContent = item.description;

    const actions = document.createElement("div");
    actions.className = "dl-row-actions";
    const a = document.createElement("a");
    a.href = item.url;
    a.setAttribute("download", item.filename);
    a.className = "btn btn-ghost btn-xs";
    a.textContent = `Download ${item.filename}`;
    const c = document.createElement("button");
    c.type = "button";
    c.className = "btn btn-ghost btn-xs";
    c.textContent = "Copy SHA-256";
    c.addEventListener("click", () =>
      copyText(item.sha256, `${item.filename} SHA-256`),
    );
    actions.append(a, c);

    row.append(rHead, p, actions);
    tableWrap.append(row);
  });

  layout.append(primary, tableWrap);
  container.append(layout);
}

resetSim();
startNoiseLoop();
setCommandTab("windows");
renderDownloads(FALLBACK_RELEASES);

fetch("./releases.json")
  .then((res) => (res.ok ? res.json() : null))
  .then((data) => {
    if (data && Array.isArray(data.artifacts)) renderDownloads(data);
  })
  .catch(() => {});
