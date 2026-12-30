(function () {
  "use strict";
  const form = document.getElementById("operatorLoginForm");
  const input = document.getElementById("operatorTokenInput");
  const btn = document.getElementById("operatorLoginBtn");
  const errEl = document.getElementById("operatorLoginError");
  if (!form || !input || !btn || !errEl) return;

  form.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    const token = (input.value || "").trim();
    if (!token) {
      errEl.textContent = "请输入 ARGUS_API_TOKEN / Please enter ARGUS_API_TOKEN.";
      return;
    }
    btn.disabled = true;
    errEl.textContent = "";
    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-ARGUS-CSRF": "1",
        },
        body: JSON.stringify({ token }),
      });
      if (resp.ok) {
        window.location.replace("/");
        return;
      }
      const data = await resp.json().catch(() => ({}));
      if (resp.status === 429) {
        errEl.textContent = "尝试次数过多，请稍后再试 / Too many attempts, please retry later.";
      } else {
        errEl.textContent = data.detail || "令牌无效 / Invalid operator token.";
      }
    } catch (_e) {
      errEl.textContent = "网络请求失败 / Network error contacting ARGUS.";
    } finally {
      btn.disabled = false;
    }
  });
})();
