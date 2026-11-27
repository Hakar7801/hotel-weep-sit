// Aegis Palace UI interactive helpers
function fillDemoLogin(username, password) {
  const u = document.getElementById("id_username");
  const p = document.getElementById("id_password");
  if (u && p) {
    u.value = username;
    p.value = password;
    u.focus();
  }
}

function setClientTamperTest(formId, inputName, amount) {
  const form = document.getElementById(formId);
  if (!form) return;
  let hidden = form.querySelector(`input[name="${inputName}"]`);
  if (!hidden) {
    hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = inputName;
    form.appendChild(hidden);
  }
  hidden.value = amount;
  form.submit();
}

function toggleMobileMenu() {
  const nav = document.getElementById("mobileNavDrawer");
  if (nav) {
    nav.classList.toggle("hidden");
  }
}

function filterRooms(statusFilter, btnEl) {
  document.querySelectorAll(".room-filter-btn").forEach((b) => {
    b.classList.remove("bg-amber-500/20", "text-amber-300", "border-amber-400/50");
    b.classList.add("bg-slate-900/70", "text-slate-300", "border-slate-700");
  });
  if (btnEl) {
    btnEl.classList.add("bg-amber-500/20", "text-amber-300", "border-amber-400/50");
    btnEl.classList.remove("bg-slate-900/70", "text-slate-300", "border-slate-700");
  }
  document.querySelectorAll(".room-card-item").forEach((card) => {
    const st = card.dataset.roomStatus;
    if (statusFilter === "ALL" || st === statusFilter) {
      card.classList.remove("hidden");
    } else {
      card.classList.add("hidden");
    }
  });
}

function updateBookingEstimate() {
  const roomSel = document.getElementById("id_room_select");
  const ciEl = document.getElementById("id_check_in_date");
  const coEl = document.getElementById("id_check_out_date");
  const promoEl = document.getElementById("id_promo_code");
  const box = document.getElementById("bookingEstimateBox");
  if (!roomSel || !ciEl || !coEl || !box) return;

  const opt = roomSel.options[roomSel.selectedIndex];
  const rate = parseFloat(opt?.dataset.rate || "0");
  const d1 = ciEl.value ? new Date(ciEl.value) : null;
  const d2 = coEl.value ? new Date(coEl.value) : null;

  if (!d1 || !d2 || d2 <= d1 || !rate) {
    box.classList.add("hidden");
    return;
  }
  const nights = Math.round((d2 - d1) / (1000 * 60 * 60 * 24));
  const subtotal = nights * rate;
  const code = (promoEl?.value || "").trim().toUpperCase();
  const discPct = code === "AEGIS20" ? 0.2 : code === "VIP15" ? 0.15 : 0;
  const discount = subtotal * discPct;
  const taxable = Math.max(0, subtotal - discount);
  const vat = taxable * 0.15;
  const total = taxable + vat;

  document.getElementById("estNights").textContent = `${nights} ليلة`;
  document.getElementById("estSubtotal").textContent = `${subtotal.toFixed(2)} SAR`;
  document.getElementById("estDiscount").textContent = `-${discount.toFixed(2)} SAR`;
  document.getElementById("estVat").textContent = `${vat.toFixed(2)} SAR`;
  document.getElementById("estTotal").textContent = `${total.toFixed(2)} SAR`;
  box.classList.remove("hidden");
}

document.addEventListener("DOMContentLoaded", () => {
  const ciEl = document.getElementById("id_check_in_date");
  const coEl = document.getElementById("id_check_out_date");
  if (ciEl && coEl && !ciEl.value && !coEl.value) {
    const today = new Date();
    const tomorrow = new Date(today.getTime() + 86400000);
    ciEl.value = today.toISOString().split("T")[0];
    coEl.value = tomorrow.toISOString().split("T")[0];
  }
  ["id_room_select", "id_check_in_date", "id_check_out_date", "id_promo_code"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener("change", updateBookingEstimate);
      el.addEventListener("input", updateBookingEstimate);
    }
  });
  updateBookingEstimate();
});
