const { test, expect } = require("@playwright/test");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const { lowContrast } = require("./theme-contrast.cjs");
const release = require("../../site/releases.json");
const portal = pathToFileURL(path.resolve("dist-site/index.html")).href;

const errors = new WeakMap();
test.beforeEach(async ({ page }) => {
  const issues = [];
  errors.set(page, issues);
  page.on("pageerror", (e) => issues.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error") issues.push(m.text());
  });
  page.on("requestfailed", (r) => issues.push(r.url()));
});
test.afterEach(async ({ page }) => expect(errors.get(page)).toEqual([]));

async function checkType(page, selectors, minimum) {
  const sizes = await page
    .locator(selectors)
    .evaluateAll((nodes) =>
      nodes
        .filter((el) => el.getClientRects().length)
        .map((el) => parseFloat(getComputedStyle(el).fontSize)),
    );
  expect(sizes.length).toBeGreaterThan(0);
  expect(Math.min(...sizes), selectors).toBeGreaterThanOrEqual(minimum);
}

async function layout(page, width) {
  await page.setViewportSize({ width, height: 850 });
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth - innerWidth,
    ),
    String(width),
  ).toBe(0);
}

test("SEO build emits deployment metadata and structured data from the site URL setting", async ({ page }) => {
  await page.goto(portal);
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
    "href",
    "https://cryptowarden.test/",
  );
  await expect(page.locator('meta[property="og:url"]')).toHaveAttribute(
    "content",
    "https://cryptowarden.test/",
  );
  const graph = JSON.parse(await page.locator('script[type="application/ld+json"]').textContent());
  expect(graph["@graph"].some((item) => item["@type"] === "SoftwareApplication")).toBe(true);
  expect(JSON.stringify(graph)).not.toContain("__SITE_URL__");
});

test("offline portal retains all release targets, snippets and keyboard controls with reduced motion", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto(portal);
  await expect(page.locator("#downloadContainer a[download]")).toHaveCount(3);
  await expect(page.locator("#heroDownload")).toHaveAttribute(
    "href",
    release.artifacts[0].url,
  );
  for (const item of release.artifacts) {
    const link = page.locator(
      '#downloadContainer a[download="' + item.filename + '"]',
    );
    await expect(link).toHaveAttribute("href", item.url);
    await link.evaluate((el) =>
      el.addEventListener("click", (e) => e.preventDefault(), { once: true }),
    );
    await link.click();
    await expect(link).toContainText("Download requested");
    await expect(page.locator("#toast")).toContainText(item.filename);
  }
  await page.locator('[data-cmd="windows"]').press("ArrowRight");
  await expect(page.locator("#cmdBlock")).toContainText(
    release.artifacts[0].sha256.toUpperCase(),
  );
  await page.locator('[data-cmd="verify"]').press("ArrowRight");
  await expect(page.locator("#cmdBlock")).toContainText(
    release.artifacts[1].filename,
  );
  await page.locator('[data-shot="overview"]').press("End");
  await expect(page.locator("#shotImg")).toHaveAttribute(
    "src",
    "./assets/console-management-desktop.webp",
  );
  await page.locator("#expandShotBtn").click();
  await expect(page.locator("#shotModal")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("#expandShotBtn")).toBeFocused();
  await page.locator("#themeToggle").click();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(page.locator("#shotImg")).toHaveAttribute(
    "src",
    "./assets/console-desktop-light.webp",
  );
  await expect(page.locator("#pauseSim")).toBeHidden();
  expect(
    await page
      .locator("[data-reveal]")
      .evaluateAll((nodes) =>
        nodes.every((node) => getComputedStyle(node).opacity === "1"),
      ),
  ).toBe(true);
});

test("checksums stay available if clipboard access is denied", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.addInitScript(() =>
    Object.defineProperty(navigator, "clipboard", { value: undefined }),
  );
  await page.goto(portal);
  for (const artifact of release.artifacts) {
    await page
      .getByRole("button", { name: "Copy SHA-256 for " + artifact.filename })
      .click();
    await expect(
      page.getByText(artifact.sha256, { exact: false }).first(),
    ).toBeVisible();
    await expect(page.locator("#toast")).toContainText("Copy unavailable");
  }
});

test("portal contrast holds from the first frame of each theme switch", async ({
  page,
}) => {
  await page.goto(portal);
  for (const theme of ["light", "dark"]) {
    // Freeze transitions in the click task so runner speed cannot hide a flash.
    await page.locator("#themeToggle").evaluate((button) => {
      button.click();
      for (const animation of document.getAnimations()) {
        if (animation instanceof CSSTransition) {
          animation.pause();
          animation.currentTime = 0;
        }
      }
    });
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    expect(await lowContrast(page), theme).toEqual([]);
  }
});

for (const theme of ["dark", "light"]) {
  test(
    theme + " download layouts, contrast, simulation and menu",
    async ({ page }) => {
      await page.goto(portal);
      await page.locator("#pauseSim").click();
      await expect(page.locator("#pauseSim")).toHaveText("Resume feed");
      if (theme === "light") await page.click("#themeToggle");
      for (const [id, score] of [
        ["btnTripCanary", "100"],
        ["btnMassRename", "85"],
        ["btnBenignZip", "20"],
        ["btnResetSim", "0"],
      ]) {
        await page.click("#" + id);
        await expect(page.locator("#simScore")).toHaveText(score);
        expect(await lowContrast(page)).toEqual([]);
      }
      for (const width of [1440, 1280, 1024, 920, 820, 768, 390, 360, 320]) {
        await layout(page, width);
        await checkType(
          page,
          ".sim-badge, .metric-head, .score-center span, .feed-line, .meta-label, .hash-text, .btn-xs, .dl-alt-meta, .pipe-node small, .footer-bottom",
          14,
        );
        await checkType(
          page,
          ".hero-lead, .dl-desc, .dl-alt-card p, .panel p, .faq-item summary",
          16,
        );
        expect(
          await page
            .locator(".hash-text")
            .evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
        ).toBe(true);
      }
      await page.click("#mobileMenuBtn");
      await expect(page.locator("#mobileNav")).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(page.locator("#mobileMenuBtn")).toBeFocused();
      await expect(page.locator("#mobileNav")).toBeHidden();
      await layout(page, 1440);
      await page.locator(".faq-item summary").first().click();
      await expect(page.locator(".faq-body").first()).toBeVisible();
    },
  );
}

test("console theme persists across login, views and lock without keyboard or CSP errors", async ({
  page,
}) => {
  await page.goto("/");
  expect(await lowContrast(page)).toEqual([]);
  await page.click("#loginThemeToggle");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  expect(await lowContrast(page)).toEqual([]);
  await page
    .getByLabel("Console access key")
    .fill("browser-test-key-never-use-in-production-12345");
  await page.getByRole("button", { name: "Unlock console" }).click();
  await expect(page.locator("#connectionLabel")).toHaveText("Live connection");
  for (const theme of ["light", "dark"]) {
    if (theme === "dark") await page.click("#themeToggle");
    await layout(page, 1440);
    for (const view of [
      "overview",
      "incidents",
      "activity",
      "protection",
      "settings",
    ]) {
      await page.click('.nav-item[data-view="' + view + '"]');
      expect(await lowContrast(page), theme + " " + view).toEqual([]);
    }
    await page.keyboard.press("Control+k");
    await expect(page.locator("#incidentSearch")).toBeFocused();
    await page.locator("#incidentRows .row-open").first().click();
    await expect(page.locator("#incidentDialog")).not.toContainText(
      /[\u2013\u2014]/,
    );
    expect(await lowContrast(page)).toEqual([]);
    await page.keyboard.press("Escape");
    await expect(page.locator("#incidentDialog")).toBeHidden();
    for (const width of [1024, 820, 390, 320]) {
      await layout(page, width);
      await checkType(
        page,
        "#demoBadge, .connection, .detection-path, .actor, .outcome",
        14,
      );
      await checkType(page, ".page-heading p, .detection-title", 16);
      const badge = await page.locator("#demoBadge").boundingBox();
      const label = await page.locator(".connection").boundingBox();
      expect(
        badge.x + badge.width <= label.x || badge.y + badge.height <= label.y,
      ).toBeTruthy();
    }
    await expect(
      page.locator("#incidentRows .row-open").first(),
    ).toBeInViewport();
  }
  await page.click("#compactLock");
  await expect(page.locator("#loginThemeToggle")).toHaveAccessibleName(
    "Switch to light mode",
  );
});
