"use strict";

const FALLBACK_RELEASES = {
  version: "3.1.0",
  released_at: "2026-12-01",
  status: "Hardened Monitoring & Response Candidate",
  artifacts: [
    {
      id: "windows-exe",
      name: "CryptoWarden Desktop App",
      filename: "CryptoWarden.exe",
      platform: "Windows 10 / 11 (x64)",
      badge: "Recommended",
      description:
        "Standalone executable with dedicated desktop app window, Windows system tray controller, and embedded local console.",
      url: "https://github.com/Ayaan-22/CryptoWarden/releases/download/v3.1.0/CryptoWarden.exe",
      size_bytes: 11497371,
      sha256:
        "779cdd0f1cb460c3a6432b6dbe674cd7fb80b1eddce1d6ed107b87eee80d56ff",
    },
    {
      id: "python-wheel",
      name: "Python Wheel Package",
      filename: "cryptowarden-3.1.0-py3-none-any.whl",
      platform: "Python 3.11+ (Windows / Linux)",
      badge: "CLI & Console",
      description:
        "Built wheel distribution for pip/venv installations with offline console assets included.",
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
        "Complete source archive including backend, dashboard, simulator, and test suite.",
      url: "https://github.com/Ayaan-22/CryptoWarden/releases/download/v3.1.0/cryptowarden-3.1.0.tar.gz",
      size_bytes: 710516,
      sha256:
        "8a4c25710dbaa8d4456eb74c88b22c8f57cefc65b956a4fcac47a47036ee8a7d",
    },
  ],
};

const SHOTS = {
  overview: {
    src: "./assets/console-desktop.webp",
    alt: "CryptoWarden 3.1 desktop console overview",
    caption:
      "Overview: analyzed event rate, canary health, open incidents, and evidence-led review queue.",
  },
  management: {
    src: "./assets/console-management-desktop.webp",
    alt: "CryptoWarden 3.1 settings and policy management",
    caption:
      "Settings & control: pause/resume collectors, edit protected directories, and review policy diffs.",
  },
};

const $ = (id) => document.getElementById(id);
const reducedMotionQuery = window.matchMedia(
  "(prefers-reduced-motion: reduce)",
);
const SITE_THEME_KEY = "cw-site-theme";
let activeReleases = FALLBACK_RELEASES;
let currentCmdTab = "windows";

function getSavedSiteTheme() {
  try {
    const saved = localStorage.getItem(SITE_THEME_KEY);
    return saved === "light" || saved === "dark" ? saved : "dark";
  } catch {
    return "dark";
  }
}

function applySiteTheme(theme) {
  const next = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  const themeMeta = document.querySelector('meta[name="theme-color"]');
  if (themeMeta)
    themeMeta.setAttribute("content", next === "light" ? "#f6f8fb" : "#06080b");
  const toLight = next === "dark";
  const btn = $("themeToggle");
  if (btn) {
    const label = btn.querySelector(".theme-label");
    if (label) label.textContent = toLight ? "Light" : "Dark";
    btn.setAttribute(
      "aria-label",
      toLight ? "Switch to light mode" : "Switch to dark mode",
    );
    btn.title = btn.getAttribute("aria-label");
    const iconEl = $("themeIcon");
    if (iconEl) {
      iconEl.replaceChildren();
      if (toLight) {
        const c = document.createElementNS(
          "http://www.w3.org/2000/svg",
          "circle",
        );
        c.setAttribute("cx", "12");
        c.setAttribute("cy", "12");
        c.setAttribute("r", "4");
        const p = document.createElementNS(
          "http://www.w3.org/2000/svg",
          "path",
        );
        p.setAttribute(
          "d",
          "M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32 1.41-1.41",
        );
        iconEl.append(c, p);
      } else {
        const p = document.createElementNS(
          "http://www.w3.org/2000/svg",
          "path",
        );
        p.setAttribute(
          "d",
          "M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11Z",
        );
        iconEl.appendChild(p);
      }
    }
  }
  drawEntropyFrame();
  updatePreview();
}

if ($("themeToggle")) {
  $("themeToggle").addEventListener("click", () => {
    const next =
      document.documentElement.dataset.theme === "light" ? "dark" : "light";
    applySiteTheme(next);
    // Switch text and surfaces together without interrupting motion or reveals.
    for (const animation of document.getAnimations()) {
      if (animation.transitionProperty?.endsWith("color")) animation.finish();
    }
    try {
      localStorage.setItem(SITE_THEME_KEY, next);
    } catch {}
  });
}

function isReducedMotion() {
  return reducedMotionQuery.matches;
}

function showToast(msg) {
  const el = $("toast");
  if (!el) return;
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => {
    el.hidden = true;
  }, 3000);
}

function formatBytes(bytes) {
  return bytes >= 1024 * 1024
    ? (bytes / (1024 * 1024)).toFixed(2) + " MB"
    : (bytes / 1024).toFixed(1) + " KB";
}

function createIcon(pathD) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "ico");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", pathD);
  svg.appendChild(path);
  return svg;
}

function flashButtonCopied(btn) {
  if (!btn) return;
  btn.classList.add("is-copied");
  const labelNode = btn.querySelector("span") || btn;
  const prev = labelNode.dataset.original || labelNode.textContent;
  labelNode.dataset.original = prev;
  labelNode.textContent = "Copied";
  clearTimeout(btn._copyTimer);
  btn._copyTimer = setTimeout(() => {
    btn.classList.remove("is-copied");
    labelNode.textContent = prev;
  }, 1800);
}

async function copyText(text, label, btn, fallback) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`Copied ${label}`);
    flashButtonCopied(btn);
  } catch {
    if (fallback) {
      fallback.open = true;
      fallback.querySelector("code").focus();
    }
    showToast("Copy unavailable. Select the text manually.");
  }
}

function bindDownloadFeedback(anchor, artifact) {
  anchor.onclick = () => {
    const label = anchor.querySelector(".dl-btn-label");
    const original = label.dataset.original || label.textContent;
    label.dataset.original = original;
    anchor.classList.add("is-downloaded");
    label.textContent = "Download requested";
    clearTimeout(anchor._dlTimer);
    anchor._dlTimer = setTimeout(() => {
      anchor.classList.remove("is-downloaded");
      label.textContent = original;
    }, 2600);
    showToast(
      "Requested " +
        artifact.filename +
        ". Check your browser downloads and verify SHA-256.",
    );
  };
}

/* Commands builder (stays synced with active release metadata) */
function getCommands(data) {
  const win =
    data.artifacts.find((a) => a.id === "windows-exe") || data.artifacts[0];
  const whl =
    data.artifacts.find((a) => a.id === "python-wheel") || data.artifacts[1];
  const whlFile = whl ? whl.filename : "cryptowarden-3.1.0-py3-none-any.whl";
  const winHash = win ? win.sha256.toUpperCase() : "";

  return {
    windows: `# Launch the desktop app (engine + app window + system tray)
.\\${win.filename}

# Run in isolated demonstration mode with sample incidents
.\\${win.filename} app --demo

# Create Windows Desktop & Start Menu shortcuts (from source repo)
.venv\\Scripts\\python tools\\create_shortcut.py`,
    verify: `# Verify SHA-256 of ${win.filename} in PowerShell
Get-FileHash .\\${win.filename} -Algorithm SHA256

# Expected digest (v${data.version}):
# ${winHash}`,
    python: `# Install wheel into a clean virtual environment
python -m venv .venv
.venv\\Scripts\\python -m pip install ${whlFile}

# Launch the desktop app window
.venv\\Scripts\\python -m src.main app`,
    demo: `# Run isolated demonstration workspace (sample records, no live kill actions)
.venv\\Scripts\\python -m src.main demo

# Generate safe file-change patterns inside a protected root
.venv\\Scripts\\python tests\\ransomware_simulator.py --directory C:\\path\\to\\root --files 20`,
  };
}

function setCommandTab(name) {
  currentCmdTab = name;
  document.querySelectorAll("[data-cmd]").forEach((btn) => {
    const active = btn.dataset.cmd === name;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  const cmds = getCommands(activeReleases);
  $("cmdBlock").textContent = cmds[name] || cmds.windows;
}

document.querySelectorAll("[data-cmd]").forEach((btn) => {
  btn.addEventListener("click", () => setCommandTab(btn.dataset.cmd));
});
$("copyCmdBtn").addEventListener("click", () =>
  copyText($("cmdBlock").textContent, "command snippet", $("copyCmdBtn")),
);

/* Interactive Detection Telemetry & Entropy Oscilloscope */
const simFeed = $("simFeed");
const simBadge = $("simBadge");
const simScore = $("simScore");
const scoreRing = $("scoreRing");
const entropyReadout = $("entropyReadout");
const canaryCount = $("canaryCount");
const canaryMatrix = $("canaryMatrix");
const entropyCanvas = $("entropyCanvas");
const RING_CIRCUMFERENCE = 251.327;

let simTimer = null;
let animFrame = null;
let simMode = "healthy"; // healthy | benign | burst | canary
let targetEntropy = 3.85;
let currentEntropy = 3.85;
let simVisible = true;
let paused = false;
function stationary() {
  return paused || isReducedMotion();
}
function baseline(i) {
  return (
    3.85 +
    0.46 * Math.sin(i * 0.47) +
    0.25 * Math.sin(i * 1.67) +
    (i % 17 === 6 ? 1.8 : 0)
  );
}
const waveSamples = Array.from({ length: 72 }, (_, i) => baseline(i));

function nowTime() {
  return new Date().toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function setScoreVisual(score, state) {
  if (simScore) simScore.textContent = String(score);
  if (scoreRing) {
    const offset =
      RING_CIRCUMFERENCE * (1 - Math.min(100, Math.max(0, score)) / 100);
    scoreRing.style.strokeDashoffset = offset.toFixed(2);
    scoreRing.style.stroke =
      state === "crit"
        ? "var(--red)"
        : state === "warn"
          ? "var(--amber)"
          : "var(--emerald)";
  }
}

function setCanaryMatrix(mode) {
  if (!canaryMatrix) return;
  const cells = canaryMatrix.querySelectorAll("span");
  cells.forEach((cell, idx) => {
    cell.classList.remove("tripped", "warn");
    if (mode === "canary" && (idx === 1 || idx === 4)) {
      cell.classList.add("tripped");
    } else if (mode === "burst" && idx % 3 === 0) {
      cell.classList.add("warn");
    }
  });
  if (canaryCount) {
    canaryCount.textContent = mode === "canary" ? "7/9 OK" : "9/9 OK";
    canaryCount.style.color =
      mode === "canary" ? "var(--crit-ink)" : "var(--emerald-bright)";
  }
}

function pushFeed(tag, text, kind = "") {
  if (!simFeed) return;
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
  simFeed.scrollTop = 0;
  while (simFeed.children.length > 7) simFeed.lastChild.remove();
}

function resetSim() {
  simMode = "healthy";
  currentEntropy = targetEntropy = 3.85;
  waveSamples.forEach((_, i) => {
    waveSamples[i] = baseline(i);
  });
  simFeed.replaceChildren();
  simBadge.className = "sim-badge ok";
  simBadge.textContent = "HEALTHY · ALERT ONLY";
  setScoreVisual(0, "ok");
  setCanaryMatrix("healthy");
  pushFeed("WATCH", "Documents\\.cw-canary-9f2a verified (sha256 ok)");
  pushFeed("WRITE", "Desktop\\notes.txt · entropy 3.84 (normal)");
  pushFeed("READY", "Loopback console listening on 127.0.0.1:8001");
  if (stationary()) drawEntropyFrame();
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
    if (simMode !== "healthy" || !simVisible || stationary() || document.hidden)
      return;
    const [tag, msg] = NOISE_EVENTS[noiseIdx % NOISE_EVENTS.length];
    noiseIdx += 1;
    pushFeed(tag, msg);
  }, 3400);
}

$("btnTripCanary").addEventListener("click", () => {
  simMode = "canary";
  targetEntropy = 7.92;
  simBadge.className = "sim-badge crit";
  simBadge.textContent = "CRITICAL · CANARY TRIP";
  setScoreVisual(100, "crit");
  setCanaryMatrix("canary");
  pushFeed("CANARY", "Documents\\.cw-canary-9f2a hash mismatch!", "alert");
  setTimeout(() => {
    if (simMode === "canary") {
      pushFeed(
        "STORE",
        "Incident #INC-1043 saved to incidents.sqlite3 (alert_only)",
        "alert",
      );
    }
  }, 220);
  if (stationary()) drawEntropyFrame();
});

$("btnMassRename").addEventListener("click", () => {
  simMode = "burst";
  targetEntropy = 7.74;
  simBadge.className = "sim-badge crit";
  simBadge.textContent = "HIGH · BURST DETECTED";
  setScoreVisual(85, "crit");
  setCanaryMatrix("burst");
  pushFeed("RENAME", "8 files renamed to *.enc in 1.4s (+35 +25)", "warn");
  setTimeout(() => {
    if (simMode === "burst") {
      pushFeed("ENTROPY", "Rapid modifications (+25) · Score 85", "alert");
    }
  }, 250);
  if (stationary()) drawEntropyFrame();
});

$("btnBenignZip").addEventListener("click", () => {
  simMode = "benign";
  targetEntropy = 7.25;
  simBadge.className = "sim-badge warn";
  simBadge.textContent = "SINGLE FILE · NO ALERT";
  setScoreVisual(20, "warn");
  setCanaryMatrix("healthy");
  pushFeed(
    "ARCHIVE",
    "Downloads\\backup.zip · entropy 7.25 (+20, single file ignored)",
    "warn",
  );
  setTimeout(() => {
    if (simMode === "benign") {
      targetEntropy = 3.92;
      pushFeed("FILTER", "No supporting activity across other files in 10s");
      if (stationary()) drawEntropyFrame();
    }
  }, 1100);
  if (stationary()) drawEntropyFrame();
});

$("btnResetSim").addEventListener("click", resetSim);

/* Canvas Entropy Waveform */
let lastWaveTick = 0;
function drawEntropyFrame(ts = 0) {
  if (!entropyCanvas) return;
  const ctx = entropyCanvas.getContext("2d");
  if (!ctx) return;

  const w = entropyCanvas.width;
  const h = entropyCanvas.height;

  const fixed = stationary();
  if (!fixed && ts && ts - lastWaveTick < 85) return;
  lastWaveTick = ts;
  currentEntropy += (targetEntropy - currentEntropy) * (fixed ? 1 : 0.24);
  const jitter = fixed
    ? 0
    : simMode === "healthy"
      ? (Math.random() - 0.5) * 1.15 + 0.4 * Math.sin(ts / 200)
      : (Math.random() - 0.5) * 0.25;
  const sample = Math.min(7.99, Math.max(1.2, currentEntropy + jitter));
  waveSamples.push(sample);
  waveSamples.shift();
  entropyReadout.textContent = sample.toFixed(2) + " bits/B";
  entropyReadout.style.color =
    sample > 7.4 && simMode !== "benign"
      ? "var(--crit-ink)"
      : sample > 6.5
        ? "var(--warn-ink)"
        : "var(--emerald-bright)";

  ctx.clearRect(0, 0, w, h);
  const styles = getComputedStyle(entropyCanvas);
  ctx.strokeStyle = styles.getPropertyValue("--track");
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let x = 0; x < w; x += w / 10) {
    ctx.moveTo(x, 0);
    ctx.lineTo(x, h);
  }
  for (let y = h / 4; y < h; y += h / 4) {
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
  }
  ctx.stroke();

  // Subtle threshold line at 7.5 bits/byte
  const threshY = h - (7.5 / 8) * (h - 12) - 6;
  ctx.strokeStyle = "rgba(245, 158, 11, 0.25)";
  ctx.setLineDash([4, 4]);
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(0, threshY);
  ctx.lineTo(w, threshY);
  ctx.stroke();
  ctx.setLineDash([]);

  const tone = {
    canary: "--red",
    burst: "--amber",
    benign: "--teal",
    healthy: "--emerald",
  };
  const strokeColor = styles.getPropertyValue(tone[simMode]).trim();
  const fillGrad = ctx.createLinearGradient(0, 0, 0, h);
  fillGrad.addColorStop(0, strokeColor + "75");
  fillGrad.addColorStop(1, strokeColor + "00");
  const step = (w - 6) / (waveSamples.length - 1);
  ctx.beginPath();
  waveSamples.forEach((val, i) => {
    const x = i * step;
    const y = h - (val / 8) * (h - 12) - 6;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });

  ctx.strokeStyle = strokeColor;
  ctx.lineWidth = 2;
  ctx.stroke();

  ctx.lineTo(w - 6, h);
  ctx.lineTo(0, h);
  ctx.closePath();
  ctx.fillStyle = fillGrad;
  ctx.fill();
  ctx.beginPath();
  ctx.arc(w - 6, h - (sample / 8) * (h - 12) - 6, 3.5, 0, Math.PI * 2);
  ctx.fillStyle = strokeColor;
  ctx.fill();
}

function tickWave(ts) {
  if (simVisible && !stationary()) {
    drawEntropyFrame(ts);
    animFrame = requestAnimationFrame(tickWave);
  } else {
    animFrame = null;
  }
}

function updatePlayback() {
  $("pauseSim").hidden = isReducedMotion();
  $("pauseSim").textContent = paused ? "Resume feed" : "Pause feed";
  if (stationary()) {
    cancelAnimationFrame(animFrame);
    animFrame = null;
    drawEntropyFrame();
  } else if (simVisible && !animFrame) {
    animFrame = requestAnimationFrame(tickWave);
  }
}
$("pauseSim").addEventListener("click", () => {
  paused = !paused;
  updatePlayback();
});
reducedMotionQuery.addEventListener("change", updatePlayback);

/* Screenshot Switcher & Lightbox Modal */
const shotImg = $("shotImg");
const shotCaption = $("shotCaption");
const shotModal = $("shotModal");
const shotModalImg = $("shotModalImg");
const shotModalTitle = $("shotModalTitle");
function updatePreview() {
  const selected = document.querySelector('[data-shot][aria-selected="true"]');
  const item = SHOTS[selected.dataset.shot];
  const light = document.documentElement.dataset.theme === "light";
  const src = light ? item.src.replace(".webp", "-light.webp") : item.src;
  if (shotImg.getAttribute("src") === src) return;
  shotImg.classList.add("is-switching");
  shotImg.onload = () => shotImg.classList.remove("is-switching");
  shotImg.onerror = () => {
    shotImg.classList.remove("is-switching");
    if (light && shotImg.getAttribute("src") !== item.src)
      shotImg.src = item.src;
    else showToast("Console preview unavailable.");
  };
  shotImg.src = src;
  shotImg.alt = item.alt;
  shotCaption.textContent = item.caption;
  shotImg.parentElement.scrollTop = 0;
}
document.querySelectorAll("[data-shot]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-shot]").forEach((b) => {
      b.classList.toggle("active", b === btn);
      b.setAttribute("aria-selected", String(b === btn));
    });
    updatePreview();
  });
});

function openShotModal() {
  if (!shotModal) return;
  shotModalImg.src = shotImg.src;
  shotModalImg.alt = shotImg.alt;
  shotModalTitle.textContent = shotImg.alt;
  shotModal.showModal();
  shotModalImg.parentElement.scrollTo(0, 0);
  document.body.style.overflow = "hidden";
  $("closeModalBtn").focus();
}

function closeShotModal() {
  if (shotModal.open) shotModal.close();
}
shotModal.addEventListener("close", () => {
  document.body.style.overflow = "";
});

if ($("expandShotBtn")) {
  $("expandShotBtn").addEventListener("click", openShotModal);
}
if ($("closeModalBtn")) {
  $("closeModalBtn").addEventListener("click", closeShotModal);
}
document.querySelectorAll("[data-modal-close]").forEach((el) => {
  el.addEventListener("click", closeShotModal);
});

/* Downloads Hub Renderer */
function buildFlagshipShieldSvg() {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "var(--emerald-bright)");
  svg.setAttribute("stroke-width", "1.9");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const p1 = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p1.setAttribute("d", "M12 3 4 6v5.5c0 4.9 8 8.5 8 8.5s8-3.6 8-8.5V6l-8-3Z");
  const p2 = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p2.setAttribute("d", "m9 12.2 2.2 2.2 4.3-4.6");
  svg.append(p1, p2);
  return svg;
}

function renderDownloads(data) {
  activeReleases = data;

  $("navVersion").textContent = "v" + data.version;
  if ($("footerVersion")) $("footerVersion").textContent = "v" + data.version;
  $("releaseVersionLabel").textContent = data.version;
  if (data.released_at && $("releaseDateLabel")) {
    $("releaseDateLabel").textContent = data.released_at;
  }
  if (data.status && $("releaseStatusLabel")) {
    $("releaseStatusLabel").textContent = data.status;
  }

  const win =
    data.artifacts.find((a) => a.id === "windows-exe") || data.artifacts[0];
  const others = data.artifacts.filter((a) => a.id !== win.id);

  const heroDl = $("heroDownload");
  if (heroDl) {
    heroDl.href = win.url;
    heroDl.setAttribute("download", win.filename);
    bindDownloadFeedback(heroDl, win);
  }
  if ($("heroSizeBadge")) {
    $("heroSizeBadge").textContent = formatBytes(win.size_bytes);
  }

  const container = $("downloadContainer");
  container.replaceChildren();

  const hub = document.createElement("div");
  hub.className = "dl-hub";

  // Flagship Windows Card
  const flagshipWrap = document.createElement("div");
  flagshipWrap.className = "dl-flagship-wrap";

  const flagship = document.createElement("div");
  flagship.className = "dl-flagship";

  flagship.addEventListener("pointermove", (e) => {
    if (isReducedMotion() || e.pointerType === "touch") return;
    const rect = flagship.getBoundingClientRect();
    const x = (((e.clientX - rect.left) / rect.width) * 100).toFixed(1) + "%";
    const y = (((e.clientY - rect.top) / rect.height) * 100).toFixed(1) + "%";
    flagship.style.setProperty("--mx", x);
    flagship.style.setProperty("--my", y);
  });

  const topGroup = document.createElement("div");

  const head = document.createElement("div");
  head.className = "dl-flagship-head";

  const prodId = document.createElement("div");
  prodId.className = "dl-product-id";

  const badgeIcon = document.createElement("div");
  badgeIcon.className = "dl-product-badge";
  badgeIcon.appendChild(buildFlagshipShieldSvg());

  const titleWrap = document.createElement("div");
  const h3 = document.createElement("h3");
  h3.textContent = win.name;
  const submeta = document.createElement("div");
  submeta.className = "dl-submeta";
  submeta.textContent = `${win.filename} · ${win.platform} · ${formatBytes(win.size_bytes)}`;
  titleWrap.append(h3, submeta);
  prodId.append(badgeIcon, titleWrap);

  const tag = document.createElement("span");
  tag.className = "ver-tag";
  tag.textContent = win.badge;
  head.append(prodId, tag);

  const desc = document.createElement("p");
  desc.className = "dl-desc";
  desc.textContent = win.description;

  const highlights = document.createElement("div");
  highlights.className = "dl-highlights";
  [
    "Embedded Local Console",
    "Native Windows Tray",
    "No Python Required",
    "Private SID ACL Store",
  ].forEach((label) => {
    const item = document.createElement("div");
    item.className = "dl-highlight";
    item.append(createIcon("m5 12 4 4L19 6"), document.createTextNode(label));
    highlights.appendChild(item);
  });

  const hashStrip = document.createElement("div");
  hashStrip.className = "hash-strip";
  const hashText = document.createElement("span");
  hashText.className = "hash-text";
  hashText.title = win.sha256;
  const hashLabel = document.createElement("strong");
  hashLabel.textContent = "SHA-256: ";
  hashText.append(hashLabel, document.createTextNode(win.sha256));

  const copyHashBtn = document.createElement("button");
  copyHashBtn.type = "button";
  copyHashBtn.setAttribute("aria-label", "Copy SHA-256 for " + win.filename);
  copyHashBtn.className = "btn btn-ghost btn-xs";
  const copySpan = document.createElement("span");
  copySpan.textContent = "Copy";
  copyHashBtn.appendChild(copySpan);
  copyHashBtn.addEventListener("click", () =>
    copyText(win.sha256, `${win.filename} SHA-256`, copyHashBtn),
  );
  hashStrip.append(hashText, copyHashBtn);

  topGroup.append(head, desc, highlights, hashStrip);

  const footGroup = document.createElement("div");
  footGroup.className = "dl-actions-foot";

  const dlBtn = document.createElement("a");
  dlBtn.href = win.url;
  dlBtn.setAttribute("download", win.filename);
  dlBtn.className = "btn btn-primary btn-glow dl-primary-cta";
  const leftSpan = document.createElement("span");
  leftSpan.className = "dl-cta-left";
  const dlLabel = document.createElement("span");
  dlLabel.className = "dl-btn-label";
  dlLabel.textContent = `Download ${win.filename}`;
  leftSpan.append(
    createIcon(
      "M12 3v12m-4.5-4.5L12 15l4.5-4.5M4 18v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2",
    ),
    dlLabel,
  );
  const rightSpan = document.createElement("span");
  rightSpan.className = "dl-cta-right";
  rightSpan.textContent = `v${data.version} · ${formatBytes(win.size_bytes)}`;
  dlBtn.append(leftSpan, rightSpan);
  bindDownloadFeedback(dlBtn, win);

  const auxRow = document.createElement("div");
  auxRow.className = "dl-aux-row";
  const auxNote = document.createElement("span");
  auxNote.textContent =
    "Hosted via GitHub Releases · Verify digest after download";
  const relLink = document.createElement("a");
  relLink.href = `https://github.com/Ayaan-22/CryptoWarden/releases/tag/v${data.version}`;
  relLink.target = "_blank";
  relLink.rel = "noopener noreferrer";
  relLink.textContent = `Release notes v${data.version}`;
  auxRow.append(auxNote, relLink);

  footGroup.append(dlBtn, auxRow);
  flagship.append(topGroup, footGroup);
  flagshipWrap.appendChild(flagship);

  // Secondary Artifacts Stack
  const stack = document.createElement("div");
  stack.className = "dl-secondary-stack";

  others.forEach((item) => {
    const card = document.createElement("div");
    card.className = "dl-alt-card";

    const top = document.createElement("div");
    const rHead = document.createElement("div");
    rHead.className = "dl-alt-head";
    const title = document.createElement("h3");
    title.textContent = item.name;
    const badge = document.createElement("span");
    badge.className = "badge-muted";
    badge.textContent = item.badge;
    rHead.append(title, badge);

    const meta = document.createElement("div");
    meta.className = "dl-alt-meta";
    meta.textContent = `${item.filename} · ${item.platform} · ${formatBytes(item.size_bytes)}`;

    const p = document.createElement("p");
    p.textContent = item.description;
    top.append(rHead, meta, p);

    const actions = document.createElement("div");
    actions.className = "dl-alt-actions";

    const dlAlt = document.createElement("a");
    dlAlt.href = item.url;
    dlAlt.setAttribute("download", item.filename);
    dlAlt.setAttribute("aria-label", "Download " + item.filename);
    dlAlt.className = "btn btn-ghost btn-xs";
    const altLabel = document.createElement("span");
    altLabel.className = "dl-btn-label";
    altLabel.textContent =
      item.id === "python-wheel" ? "Download wheel" : "Download source";
    dlAlt.append(
      createIcon(
        "M12 3v12m-4.5-4.5L12 15l4.5-4.5M4 18v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2",
      ),
      altLabel,
    );
    bindDownloadFeedback(dlAlt, item);

    const checksum = document.createElement("details");
    checksum.className = "dl-checksum";
    const summary = document.createElement("summary");
    summary.textContent = "View SHA-256";
    const digest = document.createElement("code");
    digest.tabIndex = 0;
    digest.textContent = item.sha256;
    checksum.append(summary, digest);
    top.appendChild(checksum);

    const copyAlt = document.createElement("button");
    copyAlt.type = "button";
    copyAlt.setAttribute("aria-label", "Copy SHA-256 for " + item.filename);
    copyAlt.className = "btn btn-ghost btn-xs";
    const copyAltLabel = document.createElement("span");
    copyAltLabel.textContent = "Copy SHA-256";
    copyAlt.appendChild(copyAltLabel);
    copyAlt.addEventListener("click", () =>
      copyText(item.sha256, `${item.filename} SHA-256`, copyAlt, checksum),
    );

    actions.append(dlAlt, copyAlt);
    card.append(top, actions);
    stack.appendChild(card);
  });

  hub.append(flagshipWrap, stack);
  container.appendChild(hub);

  setCommandTab(currentCmdTab);
}

/* Mobile Navigation */
const mobileMenuBtn = $("mobileMenuBtn");
const mobileNav = $("mobileNav");
if (mobileMenuBtn && mobileNav) {
  mobileMenuBtn.addEventListener("click", () => {
    const open = mobileMenuBtn.getAttribute("aria-expanded") === "true";
    mobileMenuBtn.setAttribute("aria-expanded", open ? "false" : "true");
    mobileNav.hidden = open;
  });
  mobileNav.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => {
      mobileMenuBtn.setAttribute("aria-expanded", "false");
      mobileNav.hidden = true;
    });
  });
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    if (mobileNav && !mobileNav.hidden && mobileMenuBtn) {
      mobileMenuBtn.setAttribute("aria-expanded", "false");
      mobileNav.hidden = true;
      mobileMenuBtn.focus();
    }
  }
});

window.matchMedia("(min-width: 1021px)").addEventListener("change", () => {
  mobileMenuBtn.setAttribute("aria-expanded", "false");
  mobileNav.hidden = true;
});

// Keep one tab stop per group. Each group reuses its own content panel.
for (const group of document.querySelectorAll('[role="tablist"]')) {
  const tabs = Array.from(group.querySelectorAll('[role="tab"]'));
  const panel = tabs[0].dataset.cmd ? $("cmdBlock") : $("shotPanel");
  tabs.forEach((tab, i) => {
    tab.id = panel.id + "-tab-" + i;
    tab.setAttribute("aria-controls", panel.id);
    const sync = () => {
      tabs.forEach((t) => {
        t.tabIndex = t === tab ? 0 : -1;
      });
      panel.setAttribute("aria-labelledby", tab.id);
    };
    if (tab.getAttribute("aria-selected") === "true") sync();
    tab.addEventListener("click", sync);
    tab.addEventListener("keydown", (event) => {
      const idx = {
        ArrowRight: i + 1,
        ArrowLeft: i - 1,
        Home: 0,
        End: tabs.length - 1,
      }[event.key];
      if (typeof idx !== "number") return;
      event.preventDefault();
      const target = tabs[(idx + tabs.length) % tabs.length];
      target.focus();
      target.click();
    });
  });
}

/* Scroll Progress & Active Section Spy */
const scrollProgress = $("scrollProgress");
const navLinks = document.querySelectorAll(".nav a[data-nav]");
const trackedSections = ["downloads", "console", "architecture", "boundaries"]
  .map((id) => document.getElementById(id))
  .filter(Boolean);

function updateScrollUI() {
  const doc = document.documentElement;
  const max = doc.scrollHeight - window.innerHeight;
  const ratio = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
  if (scrollProgress) {
    scrollProgress.style.transform = `scaleX(${ratio.toFixed(4)})`;
  }

  let current = "";
  const probeY = window.scrollY + 130;
  for (const sec of trackedSections) {
    if (sec.offsetTop <= probeY) current = sec.id;
  }
  navLinks.forEach((link) => {
    const active = link.dataset.nav === current;
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  });
}

window.addEventListener("scroll", updateScrollUI, { passive: true });
window.addEventListener("resize", updateScrollUI);
updateScrollUI();

/* Staggered Reveal Observer & Offscreen Canvas Pause */
const revealEls = document.querySelectorAll("[data-reveal]");
if ("IntersectionObserver" in window && !isReducedMotion()) {
  document.documentElement.classList.add("js-ready");
  const revealObserver = new IntersectionObserver(
    (entries, observer) => {
      entries.forEach((entry) => {
        if (!entry.isIntersecting) return;
        const delay = Number(entry.target.dataset.delay || 0);
        entry.target.style.transitionDelay = `${delay}ms`;
        entry.target.classList.add("is-visible");
        observer.unobserve(entry.target);
      });
    },
    { threshold: 0, rootMargin: "0px 0px -20px 0px" },
  );
  revealEls.forEach((el) => revealObserver.observe(el));
} else {
  revealEls.forEach((el) => el.classList.add("is-visible"));
}
if ("IntersectionObserver" in window && entropyCanvas) {
  const canvasObserver = new IntersectionObserver(
    (entries) => {
      simVisible = entries[0].isIntersecting;
      updatePlayback();
    },
    { threshold: 0.05 },
  );
  canvasObserver.observe(entropyCanvas);
}

/* Boot */
applySiteTheme(getSavedSiteTheme());
resetSim();
startNoiseLoop();
updatePlayback();
renderDownloads(FALLBACK_RELEASES);

if (location.protocol !== "file:") {
  fetch("./releases.json")
    .then((res) => (res.ok ? res.json() : null))
    .then((data) => {
      if (
        Array.isArray(data?.artifacts) &&
        data.artifacts.length &&
        JSON.stringify(data) !== JSON.stringify(FALLBACK_RELEASES)
      ) {
        renderDownloads(data);
      }
    })
    .catch(() => {}); // Packaged metadata stays available offline.
}
