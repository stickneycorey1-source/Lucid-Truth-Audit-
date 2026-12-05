(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const value = (id) => $(id).value.trim();
  const show = (id, data) => { $(id).textContent = typeof data === "string" ? data : JSON.stringify(data, null, 2); };
  const setState = (id, label, kind) => { const el = $(id); el.textContent = label; el.className = kind; };

  async function request(path, { key = "", body = undefined } = {}) {
    const headers = {};
    if (key) headers["X-API-Key"] = key;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method: body === undefined ? "GET" : "POST",
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store"
    });
    const raw = await response.text();
    let data;
    try { data = raw ? JSON.parse(raw) : null; } catch { data = raw; }
    if (!response.ok) {
      const detail = data && typeof data === "object" ? (data.detail || data.message || raw) : raw;
      throw new Error("HTTP " + response.status + ": " + (typeof detail === "string" ? detail : JSON.stringify(detail)));
    }
    return data;
  }

  async function refreshStatus() {
    setState("healthState", "Checking…", "pending");
    setState("readyState", "Checking…", "pending");
    const results = await Promise.allSettled([request("/healthz"), request("/readyz")]);
    const report = {};
    if (results[0].status === "fulfilled") {
      report.health = results[0].value;
      setState("healthState", results[0].value.status === "ok" ? "Online" : "Unexpected response", results[0].value.status === "ok" ? "ok" : "bad");
    } else {
      report.health_error = results[0].reason.message;
      setState("healthState", "Unavailable", "bad");
    }
    if (results[1].status === "fulfilled") {
      report.readiness = results[1].value;
      setState("readyState", results[1].value.ready ? "Ready" : "Not ready", results[1].value.ready ? "ok" : "bad");
    } else {
      report.readiness_error = results[1].reason.message;
      setState("readyState", "Unavailable", "bad");
    }
    show("serviceOutput", report);
  }

  async function withButton(id, outputId, action) {
    const button = $(id);
    button.disabled = true;
    try { show(outputId, await action()); }
    catch (error) { show(outputId, error.message); }
    finally { button.disabled = false; }
  }

  $("refreshStatus").addEventListener("click", refreshStatus);
  $("loadPolicies").addEventListener("click", () => withButton("loadPolicies", "policyOutput", async () => {
    const key = value("apiKey");
    if (!key) throw new Error("Enter a tenant or administrator API key first.");
    return request("/v1/policies", { key });
  }));
  $("runGuard").addEventListener("click", () => withButton("runGuard", "guardOutput", async () => {
    const key = value("apiKey");
    const prompt = value("guardInput");
    if (!key) throw new Error("Enter a tenant or administrator API key first.");
    if (!prompt) throw new Error("Enter a test prompt first.");
    return request("/api/v1/guard", { key, body: { model_input: prompt } });
  }));
  $("runShadow").addEventListener("click", () => withButton("runShadow", "shadowOutput", async () => {
    const key = value("shadowKey") || value("apiKey");
    const prompt = value("shadowInput");
    if (!key) throw new Error("Enter a shadow key or tenant API key first.");
    if (!prompt) throw new Error("Enter a test prompt first.");
    return request("/v1/shadow/ingest", { key, body: { prompt } });
  }));
  $("verifyAudit").addEventListener("click", () => withButton("verifyAudit", "auditOutput", async () => {
    const key = value("apiKey");
    if (!key) throw new Error("Enter an administrator API key first.");
    return request("/v1/audit/verify", { key });
  }));
  $("clearKeys").addEventListener("click", () => {
    $("apiKey").value = "";
    $("shadowKey").value = "";
    show("policyOutput", "Credentials cleared. Load policies after entering a key.");
    show("guardOutput", "No request submitted.");
    show("shadowOutput", "No event submitted.");
    show("auditOutput", "Administrator authorization required.");
  });

  refreshStatus();
})();