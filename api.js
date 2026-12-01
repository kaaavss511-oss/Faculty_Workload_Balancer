(function () {
  let csrfToken = "";

  async function request(url, options) {
    const config = Object.assign({ method: "GET", credentials: "same-origin" }, options || {});
    config.headers = Object.assign({}, config.headers || {});
    if (config.body && typeof config.body !== "string") {
      config.headers["Content-Type"] = "application/json";
      config.body = JSON.stringify(config.body);
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(config.method.toUpperCase()) && csrfToken) {
      config.headers["X-CSRF-Token"] = csrfToken;
    }

    const response = await fetch(url, config);
    let payload = {};
    try {
      payload = await response.json();
    } catch (error) {
      if (response.ok) throw new Error("The server returned an invalid response.");
    }
    if (!response.ok) throw new Error(payload.error || "Request failed.");
    return payload;
  }

  async function initialize(roles) {
    const result = await request("/api/auth/me");
    csrfToken = result.csrf_token;
    if (roles && !roles.includes(result.user.role)) {
      location.replace("/role_selection.html");
      throw new Error("This page is not available for your role.");
    }
    return result;
  }

  async function logout() {
    await request("/api/auth/logout", { method: "POST" });
    location.replace("/role_selection.html");
  }

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  window.FWB = { request, initialize, logout, escapeHtml };
})();
