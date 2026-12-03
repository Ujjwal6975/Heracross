"use strict";

(function () {
  const form = document.getElementById("login-form");
  const btn = document.getElementById("login-btn");
  const err = document.getElementById("login-error");
  const pw = document.getElementById("password");
  const eye = document.getElementById("pw-toggle");

  eye.addEventListener("click", () => {
    const show = pw.type === "password";
    pw.type = show ? "text" : "password";
    eye.classList.toggle("on", show);
    eye.setAttribute("aria-label", show ? "Hide password" : "Show password");
    eye.title = eye.getAttribute("aria-label");
    pw.focus();
  });

  // Only same-site paths, mirroring the server's check.
  function nextTarget() {
    const n = new URLSearchParams(location.search).get("next") || "/";
    return n.startsWith("/") && !n.startsWith("//") && !n.includes("\\") ? n : "/";
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    err.hidden = true;
    btn.disabled = true;
    btn.textContent = "Signing in…";
    try {
      const res = await fetch("/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: document.getElementById("username").value,
          password: document.getElementById("password").value,
        }),
      });
      if (res.ok) {
        location.replace(nextTarget());
        return;
      }
      let detail = `${res.status} ${res.statusText}`;
      try {
        const body = await res.json();
        if (typeof body.detail === "string") detail = body.detail;
      } catch (_) {}
      err.textContent = detail;
      err.hidden = false;
      document.getElementById("password").select();
    } catch (_) {
      err.textContent = "Can't reach the Heracross backend. Is scripts\\start.ps1 still running?";
      err.hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign in";
    }
  });
})();
