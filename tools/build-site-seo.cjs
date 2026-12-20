"use strict";

const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const SITE_URL_TOKEN = "__SITE_URL__";

function loadDotEnv(envPath) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) continue;
    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

function parseArgs(argv) {
  const opts = {
    src: path.join(ROOT, "site"),
    out: path.join(ROOT, "dist-site"),
    siteUrl: null,
    noindex: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--src" && argv[i + 1]) {
      opts.src = path.resolve(argv[++i]);
    } else if (arg === "--out" && argv[i + 1]) {
      opts.out = path.resolve(argv[++i]);
    } else if (arg === "--site-url" && argv[i + 1]) {
      opts.siteUrl = argv[++i];
    } else if (arg === "--noindex") {
      opts.noindex = true;
    }
  }
  return opts;
}

function normalizeSiteUrl(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) throw new Error("Set SITE_URL or a Vercel URL environment variable before building the site.");
  const withScheme = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;
  const parsed = new URL(withScheme);
  if (!/^https?:$/.test(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("SITE_URL must be a public HTTP(S) origin with an optional path, without credentials, query, or fragment.");
  }
  const pathname = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${pathname}`;
}

function resolveSiteUrl(cliUrl) {
  const candidate =
    cliUrl ||
    process.env.SITE_URL ||
    process.env.VERCEL_PROJECT_PRODUCTION_URL ||
    process.env.VERCEL_URL;
  return normalizeSiteUrl(candidate);
}

function copyDir(srcDir, outDir) {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.cpSync(srcDir, outDir, { recursive: true });
}

function main() {
  loadDotEnv(path.join(ROOT, ".env"));
  const opts = parseArgs(process.argv.slice(2));
  const siteUrl = resolveSiteUrl(opts.siteUrl);
  const isPreview =
    opts.noindex ||
    process.env.SITE_NOINDEX === "1" ||
    process.env.VERCEL_ENV === "preview";

  if (path.resolve(opts.src) !== path.resolve(opts.out)) {
    copyDir(opts.src, opts.out);
  }

  let lastMod = null;
  const releasesPath = path.join(opts.out, "releases.json");
  if (fs.existsSync(releasesPath)) {
    try {
      const releases = JSON.parse(fs.readFileSync(releasesPath, "utf8"));
      if (typeof releases.released_at === "string" && releases.released_at) {
        lastMod = releases.released_at;
      }
    } catch {
      // Keep existing sitemap lastmod if releases.json is unreadable
    }
  }

  const indexPath = path.join(opts.out, "index.html");
  if (fs.existsSync(indexPath)) {
    let html = fs.readFileSync(indexPath, "utf8");
    if (!html.includes(SITE_URL_TOKEN)) {
      throw new Error("SEO URL token is missing from site/index.html.");
    }
    html = html.split(SITE_URL_TOKEN).join(siteUrl);

    if (process.env.GOOGLE_SITE_VERIFICATION) {
      html = html.replace(
        /<meta\s+name="google-site-verification"\s+content="[^"]*"\s*\/>/i,
        `<meta\n      name="google-site-verification"\n      content="${process.env.GOOGLE_SITE_VERIFICATION}"\n    />`,
      );
    }

    if (isPreview) {
      html = html.replace(
        /<meta\s+name="robots"\s+content="[^"]*"\s*\/>/i,
        '<meta name="robots" content="noindex,nofollow" />',
      );
    }

    fs.writeFileSync(indexPath, html, "utf8");
  }

  const robotsPath = path.join(opts.out, "robots.txt");
  if (fs.existsSync(robotsPath)) {
    const robotsTxt = isPreview
      ? "User-agent: *\nDisallow: /\n"
      : `User-agent: *\nAllow: /\n\nSitemap: ${siteUrl}/sitemap.xml\n`;
    fs.writeFileSync(robotsPath, robotsTxt, "utf8");
  }

  const sitemapPath = path.join(opts.out, "sitemap.xml");
  if (fs.existsSync(sitemapPath)) {
    let sitemap = fs.readFileSync(sitemapPath, "utf8");
    sitemap = sitemap.split(SITE_URL_TOKEN).join(siteUrl);
    if (lastMod) {
      sitemap = sitemap.replace(
        /<lastmod>[^<]*<\/lastmod>/i,
        `<lastmod>${lastMod}</lastmod>`,
      );
    }
    fs.writeFileSync(sitemapPath, sitemap, "utf8");
  }

  console.log(`Built SEO site in ${path.relative(ROOT, opts.out) || "."} (noindex=${isPreview})`);
}

try {
  main();
} catch (error) {
  console.error(`SEO build failed: ${error.message}`);
  process.exitCode = 1;
}
