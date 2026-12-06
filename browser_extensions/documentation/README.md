# Netmon_UI Browser Extensions

## Privacy & Data Minimization Guarantees
Both the Chromium Manifest V3 extension (`browser_extensions/chromium`) and the Firefox WebExtension (`browser_extensions/firefox`) follow strict transparency and data-minimization rules:
- **Domain Only**: Extracts `new URL(tab.url).hostname` only. Full URL paths, query strings, search terms, form entries, cookies, and page contents are never read or transmitted.
- **Private Browsing Excluded**: Tabs where `tab.incognito === true` are skipped unconditionally.
- **User Exclusions & Pause**: The extension popup lets the user pause collection at any time or maintain a local exclusion domain list.
- **Local Loopback Only**: Transmits domain session summaries only to the paired local Netmon_UI agent on `http://127.0.0.1:8746/v1/browser-visit`.

## Installation

### Chromium / Chrome / Brave / Edge
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `Netmon_UI/browser_extensions/chromium`.
3. Ensure the authorized local endpoint agent is running (`netmon-agent-*`).

### Firefox
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on** (or package as a signed `.xpi` for persistent deployment) and select `Netmon_UI/browser_extensions/firefox/manifest.json`.

### Safari (macOS Limitation Note)
Safari Web Extensions require wrapping the WebExtension inside a signed macOS `.app` container built with Xcode (`xcrun safari-web-extension-converter`) and explicit user activation in Safari Settings -> Extensions. Until a signed Safari App Extension target is built with an Apple Developer ID certificate, Safari browsing is not collected by extension; Netmon_UI clearly labels any network DNS estimates as low-confidence unverified estimates rather than browser-verified visits.
