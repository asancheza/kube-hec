"use strict";

const root = document.documentElement;
const status = document.getElementById("ui-status");
const themeButton = document.getElementById("theme-toggle");
const systemTheme = window.matchMedia("(prefers-color-scheme: dark)");
let preferredTheme = null;
let feedbackTimer;

function notify(message) {
  window.clearTimeout(feedbackTimer);
  status.textContent = message;
  feedbackTimer = window.setTimeout(() => { status.textContent = ""; }, 6000);
}

try {
  const saved = localStorage.getItem("kube-hec-theme");
  if (saved === "dark" || saved === "light") preferredTheme = saved;
} catch (error) {
  if (!(error instanceof DOMException)) throw error;
  notify("Theme preferences are unavailable. Following your system theme.");
}

function applyTheme(theme) {
  root.dataset.theme = theme;
  const next = theme === "dark" ? "light" : "dark";
  themeButton.textContent = next === "light" ? "Light" : "Dark";
  themeButton.setAttribute("aria-label", `Switch to ${next} mode`);
}

applyTheme(preferredTheme || (systemTheme.matches ? "dark" : "light"));
themeButton.hidden = false;
themeButton.addEventListener("click", () => {
  preferredTheme = root.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(preferredTheme);
  try {
    localStorage.setItem("kube-hec-theme", preferredTheme);
  } catch (error) {
    if (!(error instanceof DOMException)) throw error;
    notify("Theme changed for this visit. Browser storage is unavailable.");
  }
});
systemTheme.addEventListener("change", event => {
  if (!preferredTheme) applyTheme(event.matches ? "dark" : "light");
});

const metrics = {
  cpu: { title: "CPU time", unit: "s", digits: 4 },
  rss: { title: "Peak resident memory", unit: "MiB", digits: 2 },
  time: { title: "Complete burst delivery", unit: "s", digits: 4 },
};
const rows = Array.from(document.querySelectorAll(".metric-row"));
const metricButtons = Array.from(document.querySelectorAll("[data-metric]"));

for (const button of metricButtons) {
  button.addEventListener("click", () => {
    const key = button.dataset.metric;
    const metric = metrics[key];
    const maximum = Math.max(...rows.map(row => Number(row.dataset[key])));
    document.getElementById("metric-title").textContent = metric.title;
    for (const row of rows) {
      const value = Number(row.dataset[key]);
      row.querySelector("[data-value]").textContent = `${value.toFixed(metric.digits)} ${metric.unit}`;
      row.querySelector(".bar-fill").style.width = `${value / maximum * 100}%`;
    }
    for (const control of metricButtons) {
      control.setAttribute("aria-pressed", String(control === button));
    }
  });
}
document.querySelector(".metric-controls").hidden = false;

if (navigator.clipboard && window.isSecureContext) {
  for (const button of document.querySelectorAll("[data-copy]")) {
    button.hidden = false;
    button.addEventListener("click", async () => {
      const command = document.getElementById(button.dataset.copy);
      try {
        await navigator.clipboard.writeText(command.textContent.trim());
        notify("Command copied. Replace example values before running.");
      } catch (error) {
        if (!(error instanceof DOMException)) throw error;
        const range = document.createRange();
        range.selectNodeContents(command);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        notify("Clipboard access was denied. The command is selected for manual copying.");
      }
    });
  }
}
