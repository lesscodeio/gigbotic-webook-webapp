// Accessible Modal & Danger Confirmation Manager (1:1 Parity with gigbotic.com Modal.tsx)
import { icons, setButtonPending } from "./components.js";

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(",");

let openLockCount = 0;

function lockBodyScroll() {
  openLockCount += 1;
  if (openLockCount === 1) {
    document.body.style.overflow = "hidden";
  }
}

function unlockBodyScroll() {
  openLockCount = Math.max(0, openLockCount - 1);
  if (openLockCount === 0) {
    document.body.style.overflow = "";
  }
}

function getFocusableElements(root) {
  return [...root.querySelectorAll(FOCUSABLE_SELECTOR)].filter(
    (el) => !el.closest(".hidden") && el.offsetParent !== null
  );
}

/**
 * Manages an accessible modal backdrop + dialog with focus trap, focus restore,
 * Escape dismiss, ref-counted body scroll lock, and inline error banner helper.
 */
export function createModalController(backdropEl, { errorEl = null, onClose = null } = {}) {
  const dialogEl = backdropEl.querySelector('[role="dialog"]');
  let isOpen = false;
  let previouslyFocused = null;

  function onKeyDown(e) {
    if (!isOpen) return;
    if (e.key === "Escape") {
      e.preventDefault();
      close();
      return;
    }
    if (e.key === "Tab" && dialogEl) {
      const focusables = getFocusableElements(dialogEl);
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey) {
        if (document.activeElement === first || !dialogEl.contains(document.activeElement)) {
          e.preventDefault();
          last.focus();
        }
      } else if (document.activeElement === last || !dialogEl.contains(document.activeElement)) {
        e.preventDefault();
        first.focus();
      }
    }
  }

  backdropEl.addEventListener("click", (e) => {
    if (e.target === backdropEl) close();
  });

  function open({ focusTarget = null } = {}) {
    if (isOpen) return;
    previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    isOpen = true;
    clearError();
    backdropEl.classList.remove("hidden");
    lockBodyScroll();
    document.addEventListener("keydown", onKeyDown);

    requestAnimationFrame(() => {
      if (focusTarget && typeof focusTarget.focus === "function") {
        focusTarget.focus();
      } else if (dialogEl) {
        const focusables = getFocusableElements(dialogEl);
        if (focusables.length) focusables[0].focus();
      }
    });
  }

  function close() {
    if (!isOpen) return;
    isOpen = false;
    backdropEl.classList.add("hidden");
    document.removeEventListener("keydown", onKeyDown);
    unlockBodyScroll();
    clearError();
    if (previouslyFocused && document.contains(previouslyFocused)) {
      previouslyFocused.focus();
    }
    previouslyFocused = null;
    onClose?.();
  }

  function setError(message) {
    if (!errorEl) return;
    errorEl.innerHTML = `${icons.xCircle()}<span></span>`;
    errorEl.querySelector("span").textContent = String(message || "An error occurred.");
    errorEl.classList.remove("hidden");
    errorEl.scrollIntoView({ block: "nearest" });
  }

  function clearError() {
    if (!errorEl) return;
    errorEl.classList.add("hidden");
    errorEl.innerHTML = "";
  }

  return {
    open,
    close,
    isOpen: () => isOpen,
    setError,
    clearError,
  };
}

/**
 * Accessible Danger Confirmation Modal (replaces blocking native `confirm()`).
 */
export function confirmDangerDialog({
  title = "Confirm action",
  description = "",
  targetName = "",
  confirmLabel = "Delete",
  pendingLabel = "Removing…",
  cancelLabel = "Cancel",
  onConfirm,
}) {
  const backdrop = document.createElement("div");
  backdrop.className = "gb-modal-backdrop hidden";

  const titleId = `gb-confirm-title-${Date.now()}`;
  const descId = `gb-confirm-desc-${Date.now()}`;

  backdrop.innerHTML = `
    <div class="gb-modal gb-modal-sm" role="dialog" aria-modal="true" aria-labelledby="${titleId}" aria-describedby="${descId}">
      <div class="gb-modal-header">
        <div class="gb-modal-title-group">
          <div class="gb-modal-icon gb-modal-icon-danger" aria-hidden="true">${icons.trash()}</div>
          <h2 class="gb-modal-title" id="${titleId}"></h2>
        </div>
        <button type="button" class="icon-btn" data-close aria-label="Close dialog">${icons.x()}</button>
      </div>
      <div class="gb-modal-content">
        <div class="alert alert-danger hidden" role="alert" data-error></div>
        <p class="confirm-description" id="${descId}"></p>
      </div>
      <div class="gb-modal-footer">
        <button type="button" class="btn btn-secondary btn-sm" data-cancel></button>
        <button type="button" class="btn btn-danger-solid btn-sm" data-confirm></button>
      </div>
    </div>
  `;

  backdrop.querySelector(`#${titleId}`).textContent = title;
  const descEl = backdrop.querySelector(`#${descId}`);
  if (targetName) {
    const parts = description.split("{name}");
    descEl.textContent = "";
    descEl.append(document.createTextNode(parts[0] || ""));
    const strong = document.createElement("span");
    strong.className = "confirm-target";
    strong.textContent = targetName;
    descEl.append(strong, document.createTextNode(parts[1] || ""));
  } else {
    descEl.textContent = description;
  }

  const cancelBtn = backdrop.querySelector("[data-cancel]");
  const confirmBtn = backdrop.querySelector("[data-confirm]");
  const closeBtn = backdrop.querySelector("[data-close]");
  const errorEl = backdrop.querySelector("[data-error]");
  cancelBtn.textContent = cancelLabel;
  confirmBtn.textContent = confirmLabel;

  document.body.appendChild(backdrop);

  const ctrl = createModalController(backdrop, {
    errorEl,
    onClose: () => backdrop.remove(),
  });

  cancelBtn.addEventListener("click", () => ctrl.close());
  closeBtn.addEventListener("click", () => ctrl.close());

  confirmBtn.addEventListener("click", async () => {
    ctrl.clearError();
    setButtonPending(confirmBtn, true, pendingLabel);
    cancelBtn.disabled = true;
    closeBtn.disabled = true;
    try {
      await onConfirm?.();
      ctrl.close();
    } catch (err) {
      setButtonPending(confirmBtn, false);
      cancelBtn.disabled = false;
      closeBtn.disabled = false;
      ctrl.setError(err?.message || "Action failed. Please try again.");
    }
  });

  ctrl.open({ focusTarget: cancelBtn });
  return ctrl;
}
