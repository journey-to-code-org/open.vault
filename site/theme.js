// Light or dark: the visitor's choice if they made one here, otherwise the
// system's. Loaded in the head, before the page is drawn, so there is no
// flash of the other one.
(() => {
  const KEY = "open.vault:theme";
  const root = document.documentElement;
  const system = matchMedia("(prefers-color-scheme: dark)");
  const systemTheme = () => (system.matches ? "dark" : "light");

  /** @returns {"dark" | "light" | null} */
  const stored = () => {
    try {
      const value = localStorage.getItem(KEY);
      return value === "dark" || value === "light" ? value : null;
    } catch {
      return null; // storage is off; follow the system
    }
  };
  /** @param {"dark" | "light" | null} choice */
  const keep = (choice) => {
    try {
      if (choice) localStorage.setItem(KEY, choice);
      else localStorage.removeItem(KEY);
    } catch {
      // the choice lasts for this visit only
    }
  };
  /** @param {"dark" | "light" | null} choice */
  const apply = (choice) => {
    if (choice) root.dataset.theme = choice;
    else delete root.dataset.theme;
  };

  apply(stored());

  document.addEventListener("DOMContentLoaded", () => {
    const button = document.getElementById("theme-toggle");
    if (!button) return;
    const other = () => ((root.dataset.theme ?? systemTheme()) === "dark" ? "light" : "dark");
    const label = () => {
      button.textContent = other() === "dark" ? "Dark" : "Light";
      button.setAttribute("aria-label", `Switch to ${other()} colors`);
    };
    button.hidden = false;
    label();
    button.addEventListener("click", () => {
      const next = other();
      // Choosing what the system already says means following the system again.
      const choice = next === systemTheme() ? null : next;
      keep(choice);
      apply(choice);
      label();
    });
    system.addEventListener("change", label);
  });
})();
