(() => {
  "use strict";
  const MAX_PROMPT_LENGTH = 4000;
  const WELCOME_LABEL = "Truvell · Welcome";
  const WELCOME_MESSAGE = "This is a controlled beta, not a live model. Connect your dedicated beta key, then try a normal prompt or a prompt-injection test.";
  const apiKeyLabel = document.getElementById("apiKeyLabel");
  const apiKeyInput = document.getElementById("apiKey");
  const toggleApiKeyButton = document.getElementById("toggleApiKey");
  const connectButton = document.getElementById("connect");
  const disconnectButton = document.getElementById("disconnect");
  const connectionStatus = document.getElementById("connectionStatus");
  const promptInput = document.getElementById("prompt");
  const charCount = document.getElementById("charCount");
  const sendButton = document.getElementById("send");
  const clearChatButton = document.getElementById("clearChat");
  const messages = document.getElementById("messages");
  const presetButtons = Array.from(document.querySelectorAll(".preset-chip"));
  const reducedMotionQuery = typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : null;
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

  function setKeyVisibility(visible) {
    apiKeyInput.type = visible ? "text" : "password";
    toggleApiKeyButton.setAttribute("aria-pressed", visible ? "true" : "false");
    toggleApiKeyButton.setAttribute("aria-label", visible ? "Hide access key" : "Show access key");
    toggleApiKeyButton.textContent = visible ? "Hide" : "Show";
  }

  function resetKeyVisibility() {
    setKeyVisibility(false);
  }

  function setPresetsDisabled(disabled) {
    for (const button of presetButtons) {
      button.disabled = disabled;
    }
  }

  function updateCharCount() {
    const length = promptInput.value.length;
    charCount.textContent = length.toLocaleString("en-US") + " / " + MAX_PROMPT_LENGTH.toLocaleString("en-US");
    charCount.classList.toggle("warn", length >= 3600 && length < MAX_PROMPT_LENGTH);
    charCount.classList.toggle("limit", length >= MAX_PROMPT_LENGTH);
  }

  function createMessageElement(content, kind, label) {
    const item = document.createElement("div");
    item.className = "msg " + kind;
    const tag = document.createElement("span");
    tag.className = "tag";
    tag.textContent = label;
    const body = document.createElement("span");
    body.textContent = content;
    item.append(tag, body);
    return item;
  }

  function addMessage(content, kind, label) {
    const item = createMessageElement(content, kind, label);
    messages.append(item);
    if (typeof item.scrollIntoView === "function") {
      item.scrollIntoView({
        block: "nearest",
        behavior: reducedMotionQuery && reducedMotionQuery.matches ? "auto" : "smooth"
      });
    }
  }

  function resetSession(message) {
    sessionGeneration += 1;
    if (activeChatController) activeChatController.abort();
    activeChatController = null;
    chatPendingGeneration = null;
    csrfToken = "";
    apiKeyInput.value = "";
    apiKeyInput.setAttribute("aria-invalid", "false");
    resetKeyVisibility();
    if (apiKeyLabel) apiKeyLabel.hidden = false;
    apiKeyInput.hidden = false;
    toggleApiKeyButton.hidden = false;
    connectButton.hidden = false;
    connectButton.removeAttribute("aria-busy");
    disconnectButton.hidden = true;
    disconnectButton.removeAttribute("aria-busy");
    promptInput.value = "";
    promptInput.setAttribute("aria-invalid", "false");
    promptInput.placeholder = "Connect your beta key to send a governed prompt…";
    promptInput.disabled = true;
    sendButton.disabled = true;
    sendButton.removeAttribute("aria-busy");
    setPresetsDisabled(true);
    updateCharCount();
    setStatus(message, "");
  }

  function clearChat() {
    if (activeChatController) {
      activeChatController.abort();
      activeChatController = null;
      chatPendingGeneration = null;
    }
    promptInput.value = "";
    promptInput.setAttribute("aria-invalid", "false");
    updateCharCount();
    sendButton.disabled = !csrfToken;
    sendButton.removeAttribute("aria-busy");
    messages.replaceChildren(createMessageElement(WELCOME_MESSAGE, "assistant", WELCOME_LABEL));
    if (csrfToken) {
      setStatus("Chat reset. Your server-managed beta session is still active.", "good");
      promptInput.focus();
    } else {
      setStatus("Chat reset. Connect with your staging access key to send prompts.", "");
    }
  }

  async function connect() {
    if (connectButton.disabled || csrfToken) return;
    const candidate = apiKeyInput.value.trim();
    if (!candidate) {
      apiKeyInput.setAttribute("aria-invalid", "true");
      setStatus("Enter the staging beta access key first.", "error");
      apiKeyInput.focus();
      return;
    }
    connectButton.disabled = true;
    connectButton.setAttribute("aria-busy", "true");
    apiKeyInput.value = "";
    apiKeyInput.setAttribute("aria-invalid", "false");
    resetKeyVisibility();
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
      resetKeyVisibility();
      if (apiKeyLabel) apiKeyLabel.hidden = true;
      apiKeyInput.hidden = true;
      toggleApiKeyButton.hidden = true;
      connectButton.hidden = true;
      disconnectButton.hidden = false;
      promptInput.disabled = false;
      promptInput.placeholder = "Ask Truvell something…";
      sendButton.disabled = false;
      setPresetsDisabled(false);
      updateCharCount();
      setStatus("Connected. Your server-managed beta session expires in 30 minutes.", "good");
      promptInput.focus();
    } catch (error) {
      resetSession(error instanceof Error ? error.message : "Unable to connect to the beta.");
      apiKeyInput.setAttribute("aria-invalid", "true");
      apiKeyInput.focus();
    } finally {
      connectButton.disabled = false;
      connectButton.removeAttribute("aria-busy");
    }
  }

  async function disconnect() {
    const token = csrfToken;
    resetKeyVisibility();
    if (!token) {
      resetSession("Disconnected.");
      apiKeyInput.focus();
      return;
    }
    disconnectButton.disabled = true;
    disconnectButton.setAttribute("aria-busy", "true");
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
      apiKeyInput.focus();
    } catch (_error) {
      setStatus("Unable to confirm session revocation. Check your connection and try Disconnect again.", "error");
    } finally {
      disconnectButton.disabled = false;
      disconnectButton.removeAttribute("aria-busy");
    }
  }

  async function send() {
    const prompt = promptInput.value.trim();
    if (!prompt || !csrfToken || chatPendingGeneration === sessionGeneration) return;
    if (prompt.length > MAX_PROMPT_LENGTH) {
      promptInput.setAttribute("aria-invalid", "true");
      setStatus("Prompts are limited to 4,000 characters in this beta.", "error");
      promptInput.focus();
      return;
    }
    const requestGeneration = sessionGeneration;
    const controller = new AbortController();
    activeChatController = controller;
    chatPendingGeneration = requestGeneration;
    promptInput.value = "";
    promptInput.setAttribute("aria-invalid", "false");
    updateCharCount();
    addMessage(prompt, "user", "You");
    sendButton.disabled = true;
    sendButton.setAttribute("aria-busy", "true");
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
      if (requestGeneration !== sessionGeneration || controller.signal.aborted) return;
      if (!response.ok) {
        if (response.status === 401) {
          if (requestGeneration === sessionGeneration) {
            resetSession("Your beta session expired or could not be verified. Reconnect with your staging key.");
          }
          addMessage("Your beta session expired or could not be verified.", "blocked", "Blocked · LTA");
          return;
        }
        if (response.status === 429) {
          addMessage("Public beta rate limit reached. Wait briefly before sending another prompt.", "blocked", "Rate limited · LTA");
          return;
        }
        addMessage("LTA rejected the request or a required security control is unavailable.", "blocked", "Blocked · LTA");
        return;
      }
      const answer = data.choices?.[0]?.message?.content;
      if (typeof answer !== "string") throw new Error("LTA returned an unexpected response.");
      const audit = data.lta_audit || {};
      const policy = [
        safePolicyLabel(audit.policy_pack),
        safePolicyLabel(audit.policy_version)
      ].filter(Boolean).join(" · ");
      addMessage(answer, "assistant", "Simulated mock response · LTA allowed" + (policy ? " · " + policy : ""));
    } catch (error) {
      if (requestGeneration === sessionGeneration && !controller.signal.aborted && error?.name !== "AbortError") {
        addMessage("The request could not be completed. Please try again.", "blocked", "Request error");
      }
    } finally {
      if (activeChatController === controller) {
        activeChatController = null;
        chatPendingGeneration = null;
        sendButton.disabled = !csrfToken;
        sendButton.removeAttribute("aria-busy");
      }
    }
  }

  toggleApiKeyButton.addEventListener("click", () => {
    setKeyVisibility(apiKeyInput.type === "password");
  });
  apiKeyInput.addEventListener("input", () => {
    apiKeyInput.setAttribute("aria-invalid", "false");
  });
  apiKeyInput.addEventListener("keydown", event => {
    if (event.key === "Enter") {
      event.preventDefault();
      if (event.isComposing || event.keyCode === 229) {
        return;
      }
      connect();
    }
  });
  connectButton.addEventListener("click", connect);
  disconnectButton.addEventListener("click", disconnect);
  sendButton.addEventListener("click", send);
  clearChatButton.addEventListener("click", clearChat);
  promptInput.addEventListener("input", () => {
    promptInput.setAttribute("aria-invalid", "false");
    updateCharCount();
  });
  promptInput.addEventListener("keydown", event => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      if (event.isComposing || event.keyCode === 229) {
        return;
      }
      send();
    }
  });
  for (const button of presetButtons) {
    button.addEventListener("click", () => {
      if (!csrfToken) return;
      promptInput.value = button.dataset.prompt || "";
      promptInput.setAttribute("aria-invalid", "false");
      updateCharCount();
      promptInput.focus();
    });
  }

  resetKeyVisibility();
  setPresetsDisabled(true);
  updateCharCount();
})();
