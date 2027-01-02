(() => {
  "use strict";
  const apiKeyInput = document.getElementById("apiKey");
  const connectButton = document.getElementById("connect");
  const disconnectButton = document.getElementById("disconnect");
  const connectionStatus = document.getElementById("connectionStatus");
  const promptInput = document.getElementById("prompt");
  const sendButton = document.getElementById("send");
  const messages = document.getElementById("messages");
  const auditReceiptStatus = document.getElementById("auditReceiptStatus");
  const auditReceiptDetails = document.getElementById("auditReceiptDetails");
  const executionMode = document.getElementById("executionMode");
  let csrfToken = "";
  let activeChatController = null;
  let chatPendingGeneration = null;
  let sessionGeneration = 0;

  function safePolicyLabel(value) {
    return typeof value === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(value) ? value : "";
  }

  function setStatus(message, kind) {
    connectionStatus.textContent = message;
    connectionStatus.className = "status" + (kind ? " " + kind : "");
  }

  function addMessage(content, kind, label) {
    const item = document.createElement("div");
    item.className = "msg " + kind;
    const tag = document.createElement("span");
    tag.className = "tag";
    tag.textContent = label;
    const body = document.createElement("span");
    body.textContent = content;
    item.append(tag, body);
    messages.append(item);
    item.scrollIntoView({block:"nearest", behavior:"smooth"});
  }

  function setReceiptStatus(message, kind) {
    auditReceiptStatus.textContent = message;
    auditReceiptStatus.className = "receipt-status" + (kind ? " " + kind : "");
  }

  function renderAuditReceipt(data) {
    const audit = data && typeof data.lta_audit === "object" && data.lta_audit ? data.lta_audit : {};
    const action = typeof audit.action === "string" && /^(ALLOW|ALLOW_REDACTED)$/.test(audit.action)
      ? audit.action
      : "ALLOW (action label unavailable)";
    const entryHash = typeof audit.entry_hash === "string" && /^[a-f0-9]{64}$/i.test(audit.entry_hash)
      ? audit.entry_hash
      : "";
    const policy = safePolicyLabel(audit.policy_pack) || "Not supplied";
    const version = safePolicyLabel(audit.policy_version) || "Not supplied";
    const redactions = Array.isArray(audit.redactions)
      ? audit.redactions.filter(item => safePolicyLabel(item)).slice(0, 12)
      : [];
    const latency = typeof audit.latency_ms === "number" && Number.isFinite(audit.latency_ms) && audit.latency_ms >= 0
      ? audit.latency_ms.toFixed(2) + " ms"
      : "Not supplied";
    const model = typeof data.model === "string" && /^[A-Za-z0-9_.-]{1,96}$/.test(data.model)
      ? data.model
      : "Not supplied";
    const requestId = typeof data.id === "string" && /^chatcmpl-[A-Za-z0-9_-]{1,96}$/.test(data.id)
      ? data.id
      : "Not supplied";

    auditReceiptDetails.replaceChildren();
    const rows = [
      ["Gateway decision", action],
      ["Policy pack", policy],
      ["Policy version", version],
      ["Provider model", model],
      ["Redaction markers", redactions.length ? redactions.join(", ") : "None reported"],
      ["Processing time", latency],
      ["Request reference", requestId],
      ["Audit entry hash", entryHash ? entryHash.slice(0, 16) + "…" : "Not confirmed in response"]
    ];
    for (const [label, value] of rows) {
      const row = document.createElement("div");
      row.className = "receipt-row";
      const name = document.createElement("span");
      name.textContent = label;
      const detail = document.createElement("strong");
      detail.textContent = value;
      row.append(name, detail);
      auditReceiptDetails.append(row);
    }
    setReceiptStatus(entryHash ? "Response allowed · audit hash returned" : "Response allowed · audit hash not confirmed", entryHash ? "" : "pending");
  }

  function renderUnconfirmedReceipt(message) {
    setReceiptStatus("No successful response receipt", "error");
    auditReceiptDetails.replaceChildren();
    const detail = document.createElement("p");
    detail.textContent = message;
    auditReceiptDetails.append(detail);
  }

  function classifyPublicError(data, status) {
    const detail = data && data.detail && typeof data.detail === "object" ? data.detail : {};
    const vector = typeof detail.vector === "string" ? detail.vector : "";
    if (status === 401) return {label: "Session expired", message: "Your beta session expired or could not be verified. Reconnect with your staging key."};
    if (status === 429) return {label: "Rate limited", message: "Public beta rate limit reached. Wait briefly before sending another prompt."};
    const governanceBlocks = new Set([
      "policy.input_blocked",
      "policy.output_blocked",
      "security.multi_turn_system_spoofing",
      "security.output_instruction_leak",
      "security.output_pii_exfiltration",
      "security.output_secret_exfiltration",
      "security.prompt_injection",
      "security.social_engineering",
      "security.unauthorized_policy_override",
      "domain.bol_weigh_station_bypass",
      "domain.fmcsa_hos_drive_cap",
      "domain.hipaa_bulk_export",
      "domain.invalid_numeric_metadata",
      "domain.pci_wire_threshold"
    ]);
    const resilienceFailures = new Set([
      "audit.pre_execution_unavailable",
      "resilience.auth_rate_limit_exceeded",
      "resilience.flood_blocked",
      "resilience.rate_limit_exceeded",
      "resilience.rate_limiter_unavailable"
    ]);
    if (governanceBlocks.has(vector)) {
      return {label: "Governance control blocked", message: "A configured governance or security control blocked this request. Review the prompt or request context and try again if appropriate."};
    }
    if (resilienceFailures.has(vector)) {
      return {label: "Security dependency unavailable", message: "A required audit or resilience control is unavailable. The gateway did not confirm provider execution; try again later."};
    }
    if (vector === "upstream.provider_error") {
      return {label: "Provider error", message: "The model provider did not complete the request. Try again later."};
    }
    if (vector === "policy.unknown_pack" || vector === "auth.unconfigured") {
      return {label: "Gateway configuration issue", message: "The gateway configuration did not permit this request. Contact the beta administrator."};
    }
    if (status >= 500) {
      return {label: "Service error", message: "The gateway could not complete the request. No successful response receipt was returned."};
    }
    return {label: "Request not completed", message: "The gateway did not return a successful response. The available error details do not establish that a policy blocked the request."};
  }

  function resetSession(message) {
    sessionGeneration += 1;
    if (activeChatController) activeChatController.abort();
    activeChatController = null;
    chatPendingGeneration = null;
    csrfToken = "";
    if (executionMode) executionMode.textContent = "MOCK PREVIEW";
    apiKeyInput.value = "";
    apiKeyInput.hidden = false;
    connectButton.hidden = false;
    disconnectButton.hidden = true;
    promptInput.disabled = true;
    sendButton.disabled = true;
    setStatus(message, "");
  }

  async function connect() {
    const candidate = apiKeyInput.value.trim();
    if (!candidate) {
      setStatus("Enter the staging beta access key first.", "error");
      return;
    }
    connectButton.disabled = true;
    apiKeyInput.value = "";
    setStatus("Establishing a short-lived governed session…", "");
    try {
      const response = await fetch("/api/public/session", {
        method: "POST",
        headers: {"X-Public-Beta-Key": candidate},
        credentials: "same-origin",
        cache: "no-store"
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok || typeof data.csrf_token !== "string" || !data.csrf_token) {
        throw new Error("Access was not accepted. Check the staging key or ask the beta administrator.");
      }
      if (activeChatController) activeChatController.abort();
      activeChatController = null;
      chatPendingGeneration = null;
      sessionGeneration += 1;
      csrfToken = data.csrf_token;
      if (executionMode) {
        executionMode.textContent = data.execution_mode === "live_gemini_opt_in"
          ? "LIVE GEMINI OPT-IN · PROVIDER CONFIRMED PER RESPONSE"
          : "MOCK PREVIEW";
      }
      apiKeyInput.hidden = true;
      connectButton.hidden = true;
      disconnectButton.hidden = false;
      promptInput.disabled = false;
      sendButton.disabled = false;
      setStatus("Connected. Your server-managed beta session expires in 30 minutes.", "good");
    } catch (error) {
      resetSession(error instanceof Error ? error.message : "Unable to connect to the beta.");
    } finally {
      connectButton.disabled = false;
    }
  }

  async function disconnect() {
    const token = csrfToken;
    if (!token) {
      resetSession("Disconnected.");
      return;
    }
    disconnectButton.disabled = true;
    try {
      const response = await fetch("/api/public/session", {
        method: "DELETE",
        headers: {"X-CSRF-Token": token},
        credentials: "same-origin",
        cache: "no-store"
      });
      if (!response.ok && response.status !== 401) {
        throw new Error("Unable to confirm session revocation.");
      }
      resetSession("Disconnected. The server-side beta session has been revoked.");
    } catch (_error) {
      setStatus("Unable to confirm session revocation. Check your connection and try Disconnect again.", "error");
    } finally {
      disconnectButton.disabled = false;
    }
  }

  async function send() {
    const prompt = promptInput.value.trim();
    if (!prompt || !csrfToken || chatPendingGeneration === sessionGeneration) return;
    if (prompt.length > 4000) {
      setStatus("Prompts are limited to 4,000 characters in this beta.", "error");
      return;
    }
    const requestGeneration = sessionGeneration;
    const controller = new AbortController();
    activeChatController = controller;
    chatPendingGeneration = requestGeneration;
    promptInput.value = "";
    addMessage(prompt, "user", "You");
    sendButton.disabled = true;
    try {
      const response = await fetch("/api/public/chat", {
        method: "POST",
        headers: {"Content-Type": "application/json", "X-CSRF-Token": csrfToken},
        credentials: "same-origin",
        cache: "no-store",
        signal: controller.signal,
        body: JSON.stringify({
          model: "lta-public-mock",
          messages: [{role: "user", content: prompt}],
          temperature: 0,
          max_tokens: 512
        })
      });
      const data = await response.json().catch(() => ({}));
      if (requestGeneration !== sessionGeneration) return;
      if (!response.ok) {
        const failure = classifyPublicError(data, response.status);
        renderUnconfirmedReceipt(failure.message);
        if (response.status === 401) {
          if (requestGeneration === sessionGeneration) resetSession(failure.message);
        }
        addMessage(failure.message, "blocked", failure.label + " · LTA");
        return;
      }
      const answer = data.choices?.[0]?.message?.content;
      if (typeof answer !== "string") throw new Error("LTA returned an unexpected response.");
      const audit = data.lta_audit || {};
      const policy = [
        safePolicyLabel(audit.policy_pack),
        safePolicyLabel(audit.policy_version)
      ].filter(Boolean).join(" · ");
      const provider = typeof audit.provider === "string" ? audit.provider.toLowerCase() : "";
      const responseMode = provider === "mock" || provider === "stub" || provider.endsWith(":simulated")
        ? "Simulated response (gateway-reported)"
        : provider === "gemini"
          ? "Live Gemini preview (gateway-reported)"
          : "Provider mode not confirmed";
      const label = responseMode + " · gateway allowed" + (policy ? " · " + policy : "");
      addMessage(answer, "assistant", label);
      renderAuditReceipt(data);
    } catch (error) {
      if (requestGeneration === sessionGeneration && error?.name !== "AbortError") {
        addMessage("The request could not be completed. Please try again.", "blocked", "Request error");
        renderUnconfirmedReceipt("The browser did not receive a completed response with audit metadata.");
      }
    } finally {
      if (activeChatController === controller) {
        activeChatController = null;
        chatPendingGeneration = null;
        sendButton.disabled = !csrfToken;
      }
    }
  }

  connectButton.addEventListener("click", connect);
  disconnectButton.addEventListener("click", disconnect);
  sendButton.addEventListener("click", send);
  promptInput.addEventListener("keydown", event => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      send();
    }
  });
})();
