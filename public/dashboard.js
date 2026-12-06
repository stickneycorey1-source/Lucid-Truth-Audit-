(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const value = (id) => $(id).value.trim();
  const show = (id, data) => { $(id).textContent = typeof data === "string" ? data : JSON.stringify(data, null, 2); };
  const setMetric = (id, label, kind) => { const el=$(id);el.textContent=label;el.className="metric "+kind; };
  const apiKey = () => value("apiKey");
  const shadowKey = () => value("shadowKey");

  async function request(path, { key = "", method = "GET", body = undefined } = {}) {
    const headers = {};
    if (key) headers["X-API-Key"] = key;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin", cache: "no-store", redirect: "error"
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

  async function withButton(id, outputId, action) {
    const button=$(id);button.disabled=true;
    try { show(outputId, await action()); }
    catch(error) { show(outputId, error.message); }
    finally { button.disabled=false; }
  }

  async function refreshStatus() {
    $("connectionState").textContent="Checking service…";
    const [health,ready]=await Promise.allSettled([request("/healthz"),request("/readyz")]);
    if(health.status==="fulfilled"){show("healthOutput",health.value);setMetric("healthMetric",health.value.status==="ok"?"ONLINE":"UNKNOWN",health.value.status==="ok"?"ok":"bad");}
    else {show("healthOutput",health.reason.message);setMetric("healthMetric","OFFLINE","bad");}
    if(ready.status==="fulfilled"){show("readyOutput",ready.value);setMetric("readyMetric",ready.value.ready?"READY":"NOT READY",ready.value.ready?"ok":"bad");}
    else {show("readyOutput",ready.reason.message);setMetric("readyMetric","UNAVAILABLE","bad");}
    $("connectionState").textContent=health.status==="fulfilled"&&ready.status==="fulfilled"&&ready.value.ready?"Gateway connected":"Gateway status requires review";
  }

  document.querySelectorAll("[data-tab]").forEach(button=>button.addEventListener("click",()=>{
    document.querySelectorAll("[data-tab]").forEach(item=>item.setAttribute("aria-selected",String(item===button)));
    document.querySelectorAll(".panel").forEach(panel=>panel.classList.toggle("active",panel.id==="panel-"+button.dataset.tab));
  }));

  $("loadPolicies").addEventListener("click",()=>withButton("loadPolicies","policyOutput",()=>{
    if(!apiKey())throw new Error("Enter a tenant or administrator API key first.");
    return request("/v1/policies",{key:apiKey()});
  }));

  $("runScan").addEventListener("click",()=>withButton("runScan","scanOutput",async()=>{
    const prompt=value("scanInput");
    if(!shadowKey())throw new Error("Enter the separately configured shadow-ingestion key first.");
    if(!prompt)throw new Error("Enter a test prompt first.");
    const result=await request("/v1/shadow/ingest",{key:shadowKey(),method:"POST",body:{prompt}});
    return {
      status:result.status,
      evaluation_status:result.evaluation_status,
      audit_status:result.audit_status,
      audit_persisted:result.audit_persisted,
      degraded:result.degraded,
      audit_id:result.audit_id,
      input_sha256:result.input_sha256,
      policy_pack:result.policy_pack,
      policy_version:result.policy_version,
      policy_sha256:result.policy_sha256,
      would_allow:result.would_allow,
      vector:result.vector,
      redactions:result.redactions,
      latency_ms:result.latency_ms,
      interpretation:"This is the gateway's shadow evaluation, not a complete model security assessment."
    };
  }));

  $("verifyAudit").addEventListener("click",()=>withButton("verifyAudit","auditOutput",()=>{
    if(!apiKey())throw new Error("Enter an administrator API key first.");
    return request("/v1/audit/verify",{key:apiKey()});
  }));

  $("loadEvents").addEventListener("click",()=>withButton("loadEvents","eventsOutput",()=>{
    if(!apiKey())throw new Error("Enter a tenant or administrator API key first.");
    return request("/v1/audit/events?limit=100",{key:apiKey()});
  }));

  $("exportAudit").addEventListener("click",()=>withButton("exportAudit","exportOutput",async()=>{
    if(!apiKey())throw new Error("Enter an administrator API key first.");
    const response=await fetch("/v1/audit/export",{headers:{"X-API-Key":apiKey()},credentials:"same-origin",cache:"no-store",redirect:"error"});
    const body=await response.text();
    if(!response.ok)throw new Error("HTTP "+response.status+": "+body.slice(0,1000));
    return body || "(empty audit export)";
  }));

  $("clearKeys").addEventListener("click",()=>{
    $("apiKey").value="";$("shadowKey").value="";
    show("policyOutput","Credentials cleared.");show("scanOutput","No evaluation submitted.");
    show("auditOutput","Administrator authorization required.");show("eventsOutput","No events loaded.");
    show("exportOutput","No export loaded.");$("authHint").textContent="Credentials cleared from page memory.";
  });

  $("apiKey").addEventListener("input",()=>{$("authHint").textContent="Credentials remain in page memory only.";});
  $("shadowKey").addEventListener("input",()=>{$("authHint").textContent="Credentials remain in page memory only.";});
  refreshStatus();
})();