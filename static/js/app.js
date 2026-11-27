// Aegis Palace UI interactive helpers
function switchAdminTab(tabId) {
  document.querySelectorAll("[data-admin-panel]").forEach((el) => {
    el.classList.add("hidden");
  });
  document.querySelectorAll("[data-admin-tab]").forEach((btn) => {
    btn.classList.remove("btn-gold");
    btn.classList.add("glass-card", "text-slate-300");
  });
  const target = document.getElementById(tabId);
  const activeBtn = document.querySelector(`[data-admin-tab="${tabId}"]`);
  if (target) target.classList.remove("hidden");
  if (activeBtn) {
    activeBtn.classList.remove("glass-card", "text-slate-300");
    activeBtn.classList.add("btn-gold");
  }
}
