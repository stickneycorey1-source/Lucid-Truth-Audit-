(() => {
  "use strict";
  async function submit(form) {
    const button = form.querySelector('button[type="submit"]');
    const output = form.querySelector("[data-form-status]");
    button.disabled = true; output.textContent = "Submitting…"; output.setAttribute("role", "status");
    try {
      const values = Object.fromEntries(new FormData(form).entries());
      values.consent = form.querySelector('[name="consent"]').checked;
      const response = await fetch("/v1/inquiries", {method:"POST",headers:{"Content-Type":"application/json"},
        credentials:"same-origin",cache:"no-store",body:JSON.stringify(values)});
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || "Submission failed. Please try again later.");
      form.reset(); output.textContent = "Received. Your inquiry is stored for administrator review. No automatic email confirmation is sent.";
      output.className = "form-status success";
    } catch (error) {
      output.textContent = typeof error.message === "string" ? error.message : "Submission failed.";
      output.className = "form-status error";
    } finally { button.disabled = false; }
  }
  document.querySelectorAll("[data-inquiry-form]").forEach(form => form.addEventListener("submit", event => {
    event.preventDefault(); if (form.reportValidity()) submit(form);
  }));
})();
