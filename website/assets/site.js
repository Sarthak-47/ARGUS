// Behaviour every page shares. Each piece does nothing if its element isn't
// on the page. The home page's 3D core is separate (core.js, built from gui/site).

/* ---- theme: the visitor's choice, or their system's ---- */
(() => {
  const root = document.documentElement, buttons = document.querySelectorAll("[data-pick]");
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const stored = () => { try { return localStorage.getItem("argus.theme"); } catch { return null; } };
  const show = () => buttons.forEach((b) => b.setAttribute("aria-pressed", b.dataset.pick === root.dataset.theme));
  buttons.forEach((b) => b.addEventListener("click", () => {
    root.dataset.theme = b.dataset.pick;
    try { localStorage.setItem("argus.theme", b.dataset.pick); } catch { /* just not remembered */ }
    show();
  }));
  dark.addEventListener("change", () => { if (!stored()) { root.dataset.theme = dark.matches ? "night" : "vermilion"; show(); } });
  show();
})();

/* ---- copy a command ---- */
document.addEventListener("click", (e) => {
  const b = e.target.closest(".cmd");
  if (!b) return;
  const code = b.querySelector("code"), label = b.querySelector("span");
  const say = (word) => { label.textContent = word; setTimeout(() => { label.textContent = "Copy"; }, 1500); };
  const select = () => { getSelection().selectAllChildren(code); say("Selected"); };
  navigator.clipboard ? navigator.clipboard.writeText(code.textContent).then(() => say("Copied"), select) : select();
});

/* ---- menu on small screens ---- */
(() => {
  const menu = document.querySelector(".menu"), nav = document.querySelector(".nav nav");
  if (!menu || !nav) return;
  const set = (open) => { nav.classList.toggle("open", open); menu.setAttribute("aria-expanded", open); };
  menu.addEventListener("click", () => set(!nav.classList.contains("open")));
  nav.addEventListener("click", (e) => { if (e.target.closest("a")) set(false); });
  addEventListener("keydown", (e) => { if (e.key === "Escape" && nav.classList.contains("open")) { set(false); menu.focus(); } });
})();

/* ---- the visitor's own system. Links still go to the latest release, because
   each file's name carries its version and would go stale. ---- */
(() => {
  const ua = `${navigator.platform || ""} ${navigator.userAgent || ""}`;
  const os = /iPhone|iPad|iPod|Android/.test(ua) ? null : /Mac/.test(ua) ? "macOS" : /Win/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : null;
  if (!os) return;
  document.querySelectorAll("[data-os-download]").forEach((b) => { b.textContent = `Download for ${os}`; });
  document.querySelectorAll(`[data-os-card="${os}"] p`).forEach((p) => { p.insertAdjacentHTML("afterbegin", '<span class="yours">Yours.</span> '); });
})();

/* ---- GitHub stars ---- */
(() => {
  const el = document.querySelector('[data-stat="stars"]');
  if (!el) return;
  fetch("https://api.github.com/repos/Sarthak-47/ARGUS")
    .then((r) => (r.ok ? r.json() : Promise.reject()))
    .then((d) => {
      if (d.stargazers_count > 0) el.textContent = ` ${d.stargazers_count.toLocaleString()} ${d.stargazers_count === 1 ? "star" : "stars"}`;
    })
    .catch(() => {});
})();

/* ---- docs: mark the section being read ---- */
(() => {
  const links = [...document.querySelectorAll(".docs > nav a")];
  if (!links.length) return;
  const heads = links.map((a) => document.getElementById(a.hash.slice(1)));
  const mark = () => {
    let k = 0;
    heads.forEach((h, i) => { if (h.getBoundingClientRect().top < 160) k = i; });
    if (innerHeight + scrollY > document.body.scrollHeight - 4) k = links.length - 1;
    links.forEach((a, i) => (i === k ? a.setAttribute("aria-current", "true") : a.removeAttribute("aria-current")));
  };
  addEventListener("scroll", mark, { passive: true });
  mark();
})();
