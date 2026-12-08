/* SecureVault Client-Side Interactions (Strict CSP-compatible, no inline handlers) */

(() => {
  "use strict";

  const formatBytes = (bytes) => {
    if (bytes < 1024) return `${bytes} B`;
    const units = ["KB", "MB", "GB"];
    let value = bytes;
    for (const unit of units) {
      value /= 1024;
      if (value < 1024) return `${value.toFixed(2)} ${unit}`;
    }
    return `${value.toFixed(2)} TB`;
  };

  /* ------------------------------------------------------------------------
     1. Accessible Show / Hide Password Toggles
     ------------------------------------------------------------------------ */
  document.querySelectorAll(".sv-toggle-password").forEach((button) => {
    button.addEventListener("click", () => {
      const targetId = button.dataset.target;
      const input = document.getElementById(targetId);
      if (!input) return;

      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      button.setAttribute("aria-pressed", String(isHidden));
      button.setAttribute(
        "aria-label",
        isHidden ? "Hide password" : "Show password"
      );

      const icon = button.querySelector("i");
      if (icon) {
        icon.classList.toggle("fa-eye", !isHidden);
        icon.classList.toggle("fa-eye-slash", isHidden);
      }
    });
  });

  /* ------------------------------------------------------------------------
     2. Password Strength Meter & Confirm Match Validation
     ------------------------------------------------------------------------ */
  const passwordInput = document.getElementById("encrypt-password");
  const confirmInput = document.getElementById("confirm-password");
  const strengthBar = document.getElementById("password-strength-bar");
  const strengthLabel = document.getElementById("password-strength-label");

  const evaluatePasswordStrength = (pwd) => {
    if (!pwd) {
      return { score: 0, label: "Not entered", cls: "", colorClass: "text-secondary" };
    }
    let score = 0;
    if (pwd.length >= 8) score += 1;
    if (pwd.length >= 12) score += 1;
    if (/[a-z]/.test(pwd) && /[A-Z]/.test(pwd)) score += 1;
    if (/\d/.test(pwd)) score += 1;
    if (/[^A-Za-z0-9]/.test(pwd)) score += 1;

    if (score <= 2) {
      return { score: 28, label: "Weak", cls: "sv-strength-weak", colorClass: "text-danger" };
    }
    if (score === 3) {
      return { score: 55, label: "Fair", cls: "sv-strength-fair", colorClass: "text-warning" };
    }
    if (score === 4) {
      return { score: 80, label: "Good", cls: "sv-strength-good", colorClass: "text-info" };
    }
    return { score: 100, label: "Strong", cls: "sv-strength-strong", colorClass: "text-success" };
  };

  if (passwordInput && strengthBar && strengthLabel) {
    passwordInput.addEventListener("input", () => {
      const result = evaluatePasswordStrength(passwordInput.value);
      strengthBar.style.width = `${result.score}%`;
      strengthBar.className = `sv-strength-fill ${result.cls}`.trim();
      strengthLabel.textContent = result.label;
      strengthLabel.className = `sv-mono fw-semibold ${result.colorClass}`;

      if (confirmInput && confirmInput.value) {
        confirmInput.setCustomValidity(
          confirmInput.value === passwordInput.value ? "" : "Passwords do not match."
        );
      }
    });
  }

  if (confirmInput && passwordInput) {
    const syncConfirmValidity = () => {
      if (!confirmInput.value) {
        confirmInput.setCustomValidity("");
        return;
      }
      confirmInput.setCustomValidity(
        confirmInput.value === passwordInput.value ? "" : "Passwords do not match."
      );
    };
    confirmInput.addEventListener("input", syncConfirmValidity);
    confirmInput.addEventListener("blur", syncConfirmValidity);
  }

  /* ------------------------------------------------------------------------
     3. Drag-and-Drop File Selection
     ------------------------------------------------------------------------ */
  const updateSelectedFileUI = (input) => {
    const dropzone = document.querySelector(`.sv-dropzone[data-input-id="${input.id}"]`);
    if (!dropzone) return;

    const content = dropzone.querySelector(".sv-dropzone-content");
    const meta = dropzone.querySelector(".sv-file-meta");
    const nameEl = meta?.querySelector('[data-role="filename"]');
    const sizeEl = meta?.querySelector('[data-role="filesize"]');

    const file = input.files && input.files[0];
    if (file && meta && nameEl && sizeEl && content) {
      nameEl.textContent = file.name;
      sizeEl.textContent = formatBytes(file.size);
      content.classList.add("d-none");
      meta.classList.remove("d-none");
    } else if (meta && content) {
      content.classList.remove("d-none");
      meta.classList.add("d-none");
    }
  };

  document.querySelectorAll(".sv-browse-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.target);
      if (input) input.click();
    });
  });

  document.querySelectorAll(".sv-clear-file-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.target);
      if (input) {
        input.value = "";
        updateSelectedFileUI(input);
      }
    });
  });

  document.querySelectorAll(".sv-file-input").forEach((input) => {
    input.addEventListener("change", () => updateSelectedFileUI(input));
  });

  document.querySelectorAll(".sv-dropzone").forEach((zone) => {
    const inputId = zone.dataset.inputId;
    const input = document.getElementById(inputId);
    if (!input) return;

    ["dragenter", "dragover"].forEach((evtName) => {
      zone.addEventListener(evtName, (evt) => {
        evt.preventDefault();
        zone.classList.add("is-dragover");
      });
    });

    ["dragleave", "drop"].forEach((evtName) => {
      zone.addEventListener(evtName, (evt) => {
        evt.preventDefault();
        zone.classList.remove("is-dragover");
      });
    });

    zone.addEventListener("drop", (evt) => {
      const files = evt.dataTransfer?.files;
      if (files && files.length > 0) {
        const dt = new DataTransfer();
        dt.items.add(files[0]);
        input.files = dt.files;
        updateSelectedFileUI(input);
      }
    });
  });

  /* ------------------------------------------------------------------------
     4. Accessible :user-invalid ARIA Sync + Fallback
     ------------------------------------------------------------------------ */
  const supportsUserInvalid = CSS.supports("selector(:user-invalid)");
  const dirtyState = new WeakMap();

  const syncInputAria = (el, isInvalid) => {
    if (!el.matches?.("input, select, textarea")) return;
    el.setAttribute("aria-invalid", isInvalid ? "true" : "false");
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute("aria-describedby") || "")
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (isInvalid) ids.push(errorId);
    if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
    else el.removeAttribute("aria-describedby");
  };

  document.querySelectorAll("input, select, textarea").forEach((el) => {
    if (!el.hasAttribute("aria-invalid")) el.setAttribute("aria-invalid", "false");
  });

  document.addEventListener(
    "blur",
    (e) => {
      const el = e.target;
      if (!el.matches?.("input, select, textarea")) return;
      if (supportsUserInvalid) {
        syncInputAria(el, el.matches(":user-invalid"));
      } else {
        const state = dirtyState.get(el) || { interacted: false };
        if (state.interacted) {
          const invalid = !el.validity.valid;
          el.classList.toggle("user-invalid-fallback", invalid);
          syncInputAria(el, invalid);
        }
      }
    },
    true
  );

  document.addEventListener("input", (e) => {
    const el = e.target;
    if (!el.matches?.("input, select, textarea")) return;
    dirtyState.set(el, { interacted: true });
    if (supportsUserInvalid) {
      syncInputAria(el, el.matches(":user-invalid"));
    } else if (el.classList.contains("user-invalid-fallback") && el.validity.valid) {
      el.classList.remove("user-invalid-fallback");
      syncInputAria(el, false);
    }
  });

  /* ------------------------------------------------------------------------
     5. AJAX Form Submission with Progress Indicator & Safe DOM Feedback
     ------------------------------------------------------------------------ */
  const renderFeedbackAlert = (container, ok, message, downloadUrl, downloadLabel) => {
    container.replaceChildren();
    const alertDiv = document.createElement("div");
    alertDiv.className = `alert sv-alert ${ok ? "sv-alert-success" : "sv-alert-danger"} mb-4`;
    alertDiv.setAttribute("role", ok ? "status" : "alert");

    const row = document.createElement("div");
    row.className =
      "d-flex flex-column flex-sm-row align-items-sm-center justify-content-between gap-3";

    const textWrap = document.createElement("div");
    textWrap.className = "d-flex align-items-center gap-2";

    const icon = document.createElement("i");
    icon.className = ok
      ? "fa-solid fa-circle-check fs-5"
      : "fa-solid fa-triangle-exclamation fs-5";
    icon.setAttribute("aria-hidden", "true");

    const span = document.createElement("span");
    span.textContent = message;

    textWrap.append(icon, span);
    row.append(textWrap);

    if (ok && downloadUrl) {
      const link = document.createElement("a");
      link.href = downloadUrl;
      link.className = "btn sv-btn-primary btn-sm flex-shrink-0";
      const dlIcon = document.createElement("i");
      dlIcon.className = "fa-solid fa-download me-1";
      dlIcon.setAttribute("aria-hidden", "true");
      link.append(dlIcon, document.createTextNode(`Download ${downloadLabel || "File"}`));
      row.append(link);
    }

    alertDiv.append(row);
    container.append(alertDiv);
  };

  document.querySelectorAll(".sv-crypto-form").forEach((form) => {
    form.addEventListener("submit", async (evt) => {
      const mode = form.dataset.mode;
      const fileInput = form.querySelector(".sv-file-input");
      const feedbackBox = document.getElementById(`${mode}-feedback`);
      const progressWrap = document.getElementById(`${mode}-progress-wrap`);
      const progressBar = document.getElementById(`${mode}-progress-bar`);
      const progressPct = document.getElementById(`${mode}-progress-pct`);
      const submitBtn = document.getElementById(`${mode}-submit-btn`);

      if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
        evt.preventDefault();
        if (feedbackBox) {
          renderFeedbackAlert(feedbackBox, false, "Please select a file before submitting.");
        }
        return;
      }

      if (!form.checkValidity()) {
        evt.preventDefault();
        form.reportValidity();
        return;
      }

      evt.preventDefault();
      const csrfMeta = document.querySelector('meta[name="csrf-token"]');
      const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

      if (submitBtn) submitBtn.disabled = true;
      if (progressWrap && progressBar && progressPct) {
        progressWrap.classList.remove("d-none");
        progressBar.style.width = "35%";
        progressBar.setAttribute("aria-valuenow", "35");
        progressPct.textContent = "35%";
      }

      let timer = setInterval(() => {
        if (!progressBar || !progressPct) return;
        const current = parseInt(progressBar.getAttribute("aria-valuenow") || "35", 10);
        if (current < 88) {
          const next = current + 11;
          progressBar.style.width = `${next}%`;
          progressBar.setAttribute("aria-valuenow", String(next));
          progressPct.textContent = `${next}%`;
        }
      }, 180);

      try {
        const response = await fetch(form.action, {
          method: "POST",
          headers: {
            "X-Requested-With": "XMLHttpRequest",
            "X-CSRFToken": csrfToken,
            Accept: "application/json",
          },
          body: new FormData(form),
        });

        clearInterval(timer);
        if (progressBar && progressPct) {
          progressBar.style.width = "100%";
          progressBar.setAttribute("aria-valuenow", "100");
          progressPct.textContent = "100%";
        }

        const payload = await response.json();
        if (feedbackBox) {
          renderFeedbackAlert(
            feedbackBox,
            Boolean(payload.ok),
            payload.ok ? payload.message : payload.error || "Operation failed.",
            payload.download_url,
            payload.encrypted_filename || payload.restored_filename
          );
        }

        if (payload.ok) {
          form.reset();
          updateSelectedFileUI(fileInput);
          if (strengthBar && strengthLabel) {
            strengthBar.style.width = "0%";
            strengthBar.className = "sv-strength-fill";
            strengthLabel.textContent = "Not entered";
            strengthLabel.className = "sv-mono fw-semibold text-secondary";
          }
        }
      } catch (_err) {
        clearInterval(timer);
        if (feedbackBox) {
          renderFeedbackAlert(
            feedbackBox,
            false,
            "Network or server error while processing your file."
          );
        }
      } finally {
        if (submitBtn) submitBtn.disabled = false;
        setTimeout(() => {
          if (progressWrap) progressWrap.classList.add("d-none");
        }, 650);
      }
    });
  });
})();
