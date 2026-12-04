const recordPrefix = "phishguard.scan.v1.";
const historyLimit = 50;

function historyKeys() {
  return Object.keys(localStorage).filter((key) => key.startsWith(recordPrefix));
}

function readHistory() {
  const records = [];
  for (const key of historyKeys()) {
    try {
      const scan = JSON.parse(localStorage.getItem(key));
      if (scan && Number.isFinite(scan.savedAt) && typeof scan.hostname === "string") {
        records.push({ key, scan });
      }
    } catch {
      // Ignore a damaged entry so the remaining history is still available.
    }
  }
  return records.sort((a, b) => b.scan.savedAt - a.scan.savedAt);
}

function textElement(tag, text) {
  const element = document.createElement(tag);
  element.textContent = text;
  return element;
}

export default function ({ parentElement, data }) {
  const root = parentElement.querySelector(".browser-history");
  const status = textElement("p", "");
  status.setAttribute("role", "status");
  root.replaceChildren(status);

  if (data?.scan) {
    try {
      const { id, ...summary } = data.scan;
      const key = recordPrefix + id;
      if (localStorage.getItem(key) === null) {
        localStorage.setItem(key, JSON.stringify({ ...summary, savedAt: Date.now() }));
        for (const old of readHistory().slice(historyLimit)) {
          localStorage.removeItem(old.key);
        }
      }
      status.textContent = "Scan summary saved in this browser.";
    } catch {
      status.textContent = "Your browser could not save this scan summary.";
    }
    return;
  }

  const list = document.createElement("ul");
  root.append(list);
  const clear = document.createElement("details");
  clear.append(textElement("summary", "Clear saved scans"));
  clear.append(textElement("p", "Remove all scan summaries saved in this browser."));
  const clearButton = textElement("button", "Clear browser history");
  clearButton.type = "button";
  clear.append(clearButton);
  root.append(clear);

  function renderHistory(message = "") {
    list.replaceChildren();
    clear.hidden = true;
    try {
      const records = readHistory().slice(0, historyLimit);
      status.textContent = message || (records.length ? "" : "No saved scans in this browser yet.");
      clear.hidden = historyKeys().length === 0;
      for (const { key, scan } of records) {
        const row = document.createElement("li");
        const details = document.createElement("div");
        details.append(
          textElement("strong", scan.hostname),
          textElement("p", `${scan.source} scan · ${scan.timestamp}`),
          textElement("p", `${scan.safetyLevel} · ${scan.scoreLabel} ${scan.score}`),
        );
        const remove = textElement("button", "Delete");
        remove.type = "button";
        remove.setAttribute("aria-label", `Delete ${scan.source} scan for ${scan.hostname} at ${scan.timestamp}`);
        remove.onclick = () => {
          try {
            localStorage.removeItem(key);
            renderHistory("Scan deleted.");
          } catch {
            status.textContent = "Your browser could not delete this scan.";
          }
        };
        row.append(details, remove);
        list.append(row);
      }
    } catch {
      status.textContent = "Your browser could not open saved scans.";
    }
  }

  clearButton.onclick = () => {
    try {
      for (const key of historyKeys()) {
        localStorage.removeItem(key);
      }
      clear.open = false;
      renderHistory("Saved scans cleared.");
    } catch {
      renderHistory("Your browser could not clear saved scans.");
    }
  };
  renderHistory();

  function refreshFromOtherTab(event) {
    if (event.storageArea === localStorage && (event.key === null || event.key.startsWith(recordPrefix))) {
      renderHistory();
    }
  }
  window.addEventListener("storage", refreshFromOtherTab);
  return () => window.removeEventListener("storage", refreshFromOtherTab);
}
