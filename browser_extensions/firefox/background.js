const AGENT_ENDPOINT = "http://127.0.0.1:8746/v1/browser-visit";
const ACTIVE_ENDPOINT = "http://127.0.0.1:8746/v1/browser-active";

let activeState = {
  domain: null,
  startedAt: null,
  tabId: null,
  isIncognito: false
};

async function getConfig() {
  return await browser.storage.local.get({
    paused: false,
    excludedDomains: ["localhost", "127.0.0.1"]
  });
}

function extractDomainOnly(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    if (!["http:", "https:"].includes(parsed.protocol)) return null;
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}

async function flushActiveSession() {
  if (!activeState.domain || !activeState.startedAt || activeState.isIncognito) {
    activeState = { domain: null, startedAt: null, tabId: null, isIncognito: false };
    await clearActiveSnapshot();
    return;
  }
  const cfg = await getConfig();
  if (cfg.paused || (cfg.excludedDomains || []).includes(activeState.domain)) {
    activeState = { domain: null, startedAt: null, tabId: null, isIncognito: false };
    await clearActiveSnapshot();
    return;
  }
  const endTs = new Date();
  const durationSec = (endTs.getTime() - activeState.startedAt.getTime()) / 1000.0;
  const payload = {
    domain: activeState.domain,
    browser: "firefox",
    start_time: activeState.startedAt.toISOString(),
    end_time: endTs.toISOString(),
    active_duration_seconds: Math.max(0, Math.round(durationSec * 10) / 10),
    visit_count: 1
  };
  activeState = { domain: null, startedAt: null, tabId: null, isIncognito: false };
  await clearActiveSnapshot();
  if (durationSec < 1.0) return;

  try {
    await fetch(AGENT_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
  } catch {}
}

async function clearActiveSnapshot() {
  try {
    await fetch(ACTIVE_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ active: false })
    });
  } catch {}
}

async function publishActiveSnapshot() {
  if (!activeState.domain || !activeState.startedAt || activeState.isIncognito) {
    await clearActiveSnapshot();
    return;
  }
  const cfg = await getConfig();
  if (cfg.paused || (cfg.excludedDomains || []).includes(activeState.domain)) {
    await clearActiveSnapshot();
    return;
  }
  try {
    await fetch(ACTIVE_ENDPOINT, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        active: true,
        domain: activeState.domain,
        browser: "firefox",
        start_time: activeState.startedAt.toISOString()
      })
    });
  } catch {}
}

async function handleActiveTab(tab) {
  await flushActiveSession();
  if (!tab || tab.incognito || !tab.url) {
    await clearActiveSnapshot();
    return;
  }
  const domain = extractDomainOnly(tab.url);
  if (!domain) {
    await clearActiveSnapshot();
    return;
  }
  activeState = {
    domain,
    startedAt: new Date(),
    tabId: tab.id,
    isIncognito: Boolean(tab.incognito)
  };
  await publishActiveSnapshot();
}

browser.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await browser.tabs.get(tabId);
    await handleActiveTab(tab);
  } catch {}
});

browser.tabs.onUpdated.addListener(async (_tabId, changeInfo, tab) => {
  if (tab.active && changeInfo.url) {
    await handleActiveTab(tab);
  }
});

browser.windows.onFocusChanged.addListener(async (windowId) => {
  if (windowId === browser.windows.WINDOW_ID_NONE) {
    await flushActiveSession();
    return;
  }
  const tabs = await browser.tabs.query({ active: true, windowId });
  if (tabs[0]) await handleActiveTab(tabs[0]);
});

browser.idle.onStateChanged.addListener(async (state) => {
  if (state !== "active") {
    await flushActiveSession();
  }
});

async function syncFocusedTab() {
  const [tab] = await browser.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tab) {
    await flushActiveSession();
    return;
  }
  const domain = extractDomainOnly(tab.url || "");
  if (tab.id === activeState.tabId && domain === activeState.domain) {
    await publishActiveSnapshot();
  } else {
    await handleActiveTab(tab);
  }
}

browser.alarms.create("netmon-active-page", { periodInMinutes: 0.5 });
browser.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "netmon-active-page") syncFocusedTab().catch(() => {});
});
browser.runtime.onStartup.addListener(() => syncFocusedTab().catch(() => {}));
browser.runtime.onInstalled.addListener(() => syncFocusedTab().catch(() => {}));
browser.storage.onChanged.addListener((changes) => {
  if (changes.paused && changes.paused.newValue) flushActiveSession().catch(() => {});
});
