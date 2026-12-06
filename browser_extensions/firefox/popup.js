document.addEventListener("DOMContentLoaded", async () => {
  const chkPaused = document.getElementById("chkPaused");
  const txtExcluded = document.getElementById("txtExcluded");
  const btnSave = document.getElementById("btnSave");

  const data = await browser.storage.local.get({
    paused: false,
    excludedDomains: ["localhost", "127.0.0.1"]
  });
  chkPaused.checked = Boolean(data.paused);
  txtExcluded.value = (data.excludedDomains || []).join("\n");

  btnSave.addEventListener("click", async () => {
    const domains = txtExcluded.value
      .split(/\r?\n/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    await browser.storage.local.set({
      paused: chkPaused.checked,
      excludedDomains: domains
    });
    btnSave.textContent = "Saved!";
    setTimeout(() => (btnSave.textContent = "Save Preferences"), 1200);
  });
});
