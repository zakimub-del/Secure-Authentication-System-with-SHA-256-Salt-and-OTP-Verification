/* ──────────────────────────────────────────────
   AuthSHA256 — Main JavaScript
   ────────────────────────────────────────────── */

document.addEventListener('DOMContentLoaded', function () {

  // ── Sidebar Toggle (mobile) ──────────────────
  const sidebarToggle = document.getElementById('sidebarToggle');
  const sidebar       = document.getElementById('sidebar');

  if (sidebarToggle && sidebar) {
    sidebarToggle.addEventListener('click', function () {
      sidebar.classList.toggle('open');
    });

    // Close sidebar on outside click (mobile)
    document.addEventListener('click', function (e) {
      if (window.innerWidth < 769 &&
          sidebar.classList.contains('open') &&
          !sidebar.contains(e.target) &&
          e.target !== sidebarToggle) {
        sidebar.classList.remove('open');
      }
    });
  }

  // ── Live Clock ───────────────────────────────
  const clockEl = document.getElementById('liveClock');
  if (clockEl) {
    function updateClock() {
      const now = new Date();
      clockEl.textContent = now.toLocaleTimeString('id-ID', {
        hour: '2-digit', minute: '2-digit', second: '2-digit'
      });
    }
    updateClock();
    setInterval(updateClock, 1000);
  }

  // ── Password Toggle (show/hide) ──────────────
  document.querySelectorAll('.toggle-pw').forEach(function (btn) {
    btn.addEventListener('click', function () {
      const targetId = this.dataset.target;
      const input    = document.getElementById(targetId);
      const icon     = this.querySelector('i');
      if (!input) return;
      if (input.type === 'password') {
        input.type   = 'text';
        icon.className = 'bi bi-eye-slash';
      } else {
        input.type   = 'password';
        icon.className = 'bi bi-eye';
      }
    });
  });

  // ── Auto-dismiss flash alerts ─────────────────
  document.querySelectorAll('.alert').forEach(function (alert) {
    setTimeout(function () {
      const bsAlert = bootstrap.Alert.getOrCreateInstance(alert);
      if (bsAlert) bsAlert.close();
    }, 6000);
  });

  // ── Confirm before logout ─────────────────────
  document.querySelectorAll('a[href*="logout"]').forEach(function (link) {
    // skip sidebar logout link (it has its own redirect)
    // only intercept if user explicitly clicks the topbar logout
    link.addEventListener('click', function (e) {
      if (!confirm('Apakah Anda yakin ingin logout?')) {
        e.preventDefault();
      }
    });
  });

  // ── Session timeout warning (25 min) ─────────
  const SESSION_WARN_MS = 25 * 60 * 1000; // 25 minutes
  const isLoggedIn = document.querySelector('#sidebar') !== null;
  if (isLoggedIn) {
    setTimeout(function () {
      if (confirm('Sesi Anda akan berakhir dalam 5 menit. Lanjutkan?')) {
        // user acknowledged; session will expire naturally
      }
    }, SESSION_WARN_MS);
  }

  // ── Animate stat card numbers ────────────────
  document.querySelectorAll('.stat-value').forEach(function (el) {
    const target = parseInt(el.textContent, 10);
    if (isNaN(target) || target === 0) return;
    let current  = 0;
    const step   = Math.ceil(target / 20);
    const timer  = setInterval(function () {
      current += step;
      if (current >= target) { current = target; clearInterval(timer); }
      el.textContent = current;
    }, 30);
  });

  // ── Tooltip init ────────────────────────────
  document.querySelectorAll('[title]').forEach(function (el) {
    new bootstrap.Tooltip(el, { trigger: 'hover' });
  });

});
