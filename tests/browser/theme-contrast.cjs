// Estimate text contrast against ancestor fills, including translucent surfaces
// and each gradient stop. Screenshots still cover effects such as shadows.
async function lowContrast(page) {
  return page.evaluate(() => {
    const rgb = (s) => s.match(/[\d.]+/g).map(Number);
    function blend([r, g, b, a = 1], base) {
      return [r, g, b].map((value, i) => value * a + base[i] * (1 - a));
    }
    function luminance(color) {
      const [r, g, b] = color
        .map((n) => n / 255)
        .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }
    function contrast(fg, bg) {
      const a = luminance(blend(fg, bg)),
        b = luminance(bg);
      return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    }
    const memo = new Map();
    function backgrounds(el) {
      if (!el) return [[255, 255, 255]];
      if (memo.has(el)) return memo.get(el);
      const style = getComputedStyle(el);
      const fill = rgb(style.backgroundColor);
      const bases =
        fill[3] === undefined
          ? [fill]
          : backgrounds(el.parentElement).map((bg) => blend(fill, bg));
      const stops =
        style.backgroundClip === "text"
          ? null
          : style.backgroundImage.match(/rgba?\([^)]+\)/g);
      const values = stops
        ? stops.flatMap((stop) => bases.map((bg) => blend(rgb(stop), bg)))
        : bases;
      memo.set(el, values);
      return values;
    }
    const issues = new Set();
    for (const el of document.querySelectorAll("body *")) {
      if (
        !el.getClientRects().length ||
        el.closest("svg,script,style,option") ||
        el.matches(":disabled")
      )
        continue;
      if (
        ![...el.childNodes].some(
          (n) => n.nodeType === Node.TEXT_NODE && n.textContent.trim(),
        ) &&
        !el.matches("input:not([type=checkbox]),select,textarea")
      )
        continue;
      const cs = getComputedStyle(el);
      const colors =
        cs.backgroundClip === "text"
          ? cs.backgroundImage.match(/rgba?\([^)]+\)/g)
          : [cs.color];
      const min = Math.min(
        ...colors.flatMap((color) =>
          backgrounds(el).map((bg) => contrast(rgb(color), bg)),
        ),
      );
      const large =
        parseFloat(cs.fontSize) >= (Number(cs.fontWeight) >= 700 ? 18.67 : 24);
      if (min < (large ? 3 : 4.5))
        issues.add(
          [
            el.id || el.className || el.tagName,
            colors.join(", "),
            min.toFixed(2),
          ].join(" "),
        );
    }
    return [...issues];
  });
}
module.exports = { lowContrast };
