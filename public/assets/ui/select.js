// Accessible Portaled Custom <Select> (1:1 Parity with gigbotic.com Select.tsx)
// Replaces all raw <select> elements with keyboard nav, viewport clamping & capture-phase Escape guard.
import { icons } from "./components.js";

let selectSeq = 0;
let activeCloseFn = null;

export function createSelect({
  container,
  id = "",
  ariaLabel = "",
  ariaLabelledBy = "",
  options = [],
  value = "",
  placeholder = "Select…",
  size = "md", // "sm" | "md"
  variant = "default", // "default" | "pill" | "compact" | "showcase"
  resetAfterSelect = false,
  onChange = null,
} = {}) {
  const uid = `gb-select-${++selectSeq}`;
  const listboxId = `${uid}-listbox`;

  let currentOptions = Array.isArray(options) ? [...options] : [];
  let currentValue = String(value ?? "");
  let open = false;
  let highlightedIdx = -1;
  let popoverEl = null;

  const trigger = document.createElement("button");
  trigger.type = "button";
  if (id) trigger.id = id;
  trigger.className = buildTriggerClass(size, variant);
  trigger.setAttribute("role", "combobox");
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");
  trigger.setAttribute("aria-controls", listboxId);
  if (ariaLabel) trigger.setAttribute("aria-label", ariaLabel);
  if (ariaLabelledBy) trigger.setAttribute("aria-labelledby", ariaLabelledBy);

  const labelSpan = document.createElement("span");
  labelSpan.className = "gb-select-label";

  const chevWrap = document.createElement("span");
  chevWrap.setAttribute("aria-hidden", "true");
  chevWrap.innerHTML = icons.chevronDown("gb-select-chevron");

  trigger.append(labelSpan, chevWrap.firstElementChild);

  function buildTriggerClass(sz, vr) {
    const parts = ["gb-select-trigger"];
    if (sz === "sm") parts.push("gb-select-trigger-sm");
    if (vr === "pill") parts.push("gb-select-trigger-pill");
    else if (vr === "compact") parts.push("gb-select-trigger-compact");
    else if (vr === "showcase") parts.push("gb-select-trigger-pill", "gb-select-trigger-showcase");
    return parts.join(" ");
  }

  function renderTriggerLabel() {
    const found = currentOptions.find((o) => String(o.value) === currentValue);
    if (found && !resetAfterSelect) {
      labelSpan.textContent = found.label;
      labelSpan.classList.remove("gb-select-placeholder");
    } else {
      labelSpan.textContent = placeholder;
      labelSpan.classList.add("gb-select-placeholder");
    }
  }

  function positionPopover() {
    if (!popoverEl) return;
    const rect = trigger.getBoundingClientRect();
    const vv = window.visualViewport;
    const vpWidth = vv ? vv.width : window.innerWidth;
    const vpHeight = vv ? vv.height : window.innerHeight;
    const vpLeft = vv ? vv.offsetLeft : 0;
    const vpTop = vv ? vv.offsetTop : 0;
    const margin = 12;

    const minWidth = Math.max(rect.width, 160);
    const maxWidth = Math.min(360, vpWidth - margin * 2);
    const width = Math.min(Math.max(minWidth, rect.width), maxWidth);

    let left = rect.left;
    if (left + width > vpLeft + vpWidth - margin) {
      left = Math.max(vpLeft + margin, vpLeft + vpWidth - margin - width);
    }
    if (left < vpLeft + margin) left = vpLeft + margin;

    popoverEl.style.width = `${Math.round(width)}px`;
    popoverEl.style.left = `${Math.round(left)}px`;

    const popHeight = popoverEl.offsetHeight || 220;
    const spaceBelow = (vpTop + vpHeight - margin) - rect.bottom - 6;
    const spaceAbove = rect.top - (vpTop + margin) - 6;

    if (spaceBelow >= popHeight || spaceBelow >= spaceAbove) {
      popoverEl.style.top = `${Math.round(rect.bottom + 6)}px`;
      popoverEl.style.maxHeight = `${Math.max(120, Math.min(320, Math.floor(spaceBelow)))}px`;
    } else {
      const clampedH = Math.max(120, Math.min(320, Math.floor(spaceAbove)));
      popoverEl.style.maxHeight = `${clampedH}px`;
      const actualH = Math.min(popHeight, clampedH);
      popoverEl.style.top = `${Math.round(Math.max(vpTop + margin, rect.top - actualH - 6))}px`;
    }
  }

  function updateHighlight(idx) {
    if (!popoverEl || !currentOptions.length) return;
    highlightedIdx = Math.max(0, Math.min(currentOptions.length - 1, idx));
    const items = popoverEl.querySelectorAll('[role="option"]');
    items.forEach((item, i) => {
      const active = i === highlightedIdx;
      item.dataset.highlighted = active ? "true" : "false";
      if (active) {
        trigger.setAttribute("aria-activedescendant", item.id);
        item.scrollIntoView({ block: "nearest" });
      }
    });
  }

  function selectOption(opt) {
    if (!opt) return;
    const nextVal = String(opt.value);
    if (resetAfterSelect) {
      close({ restoreFocus: true });
      onChange?.(nextVal, opt);
      return;
    }
    const changed = nextVal !== currentValue;
    currentValue = nextVal;
    renderTriggerLabel();
    close({ restoreFocus: true });
    if (changed) onChange?.(currentValue, opt);
  }

  function onCaptureKeyDown(e) {
    if (!open) return;
    if (e.key === "Escape") {
      // Capture phase prevents Escape from bubbling to parent Modal!
      e.preventDefault();
      e.stopPropagation();
      close({ restoreFocus: true });
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      updateHighlight(highlightedIdx + 1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      updateHighlight(highlightedIdx - 1);
    } else if (e.key === "Home") {
      e.preventDefault();
      updateHighlight(0);
    } else if (e.key === "End") {
      e.preventDefault();
      updateHighlight(currentOptions.length - 1);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      selectOption(currentOptions[highlightedIdx]);
    } else if (e.key === "Tab") {
      close({ restoreFocus: false });
    } else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const ch = e.key.toLowerCase();
      const start = (highlightedIdx + 1) % currentOptions.length;
      for (let i = 0; i < currentOptions.length; i += 1) {
        const candIdx = (start + i) % currentOptions.length;
        if (currentOptions[candIdx].label.toLowerCase().startsWith(ch)) {
          updateHighlight(candIdx);
          break;
        }
      }
    }
  }

  function onPointerDownOutside(e) {
    if (!open) return;
    if (trigger.contains(e.target)) return;
    if (popoverEl && popoverEl.contains(e.target)) return;
    close({ restoreFocus: false });
  }

  function onViewportChange() {
    if (open) positionPopover();
  }

  function openMenu() {
    if (open || trigger.disabled) return;
    if (activeCloseFn && activeCloseFn !== close) activeCloseFn({ restoreFocus: false });
    open = true;
    activeCloseFn = close;
    trigger.setAttribute("aria-expanded", "true");

    popoverEl = document.createElement("div");
    popoverEl.id = listboxId;
    popoverEl.className = "gb-select-popover";
    popoverEl.setAttribute("role", "listbox");

    currentOptions.forEach((opt, idx) => {
      const optVal = String(opt.value);
      const selected = !resetAfterSelect && optVal === currentValue;
      const item = document.createElement("button");
      item.type = "button";
      item.id = `${uid}-opt-${idx}`;
      item.className = "gb-select-option";
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", selected ? "true" : "false");
      item.tabIndex = -1;

      const text = document.createElement("span");
      text.className = "gb-select-option-label";
      text.textContent = opt.label;
      text.title = opt.label;
      item.appendChild(text);

      if (selected) {
        const chk = document.createElement("span");
        chk.setAttribute("aria-hidden", "true");
        chk.innerHTML = icons.check("gb-select-check");
        item.appendChild(chk.firstElementChild);
      }

      item.addEventListener("mouseenter", () => updateHighlight(idx));
      item.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        selectOption(opt);
      });
      popoverEl.appendChild(item);
    });

    document.body.appendChild(popoverEl);
    positionPopover();

    const selectedIdx = currentOptions.findIndex((o) => String(o.value) === currentValue);
    updateHighlight(selectedIdx >= 0 ? selectedIdx : 0);

    window.addEventListener("keydown", onCaptureKeyDown, true);
    document.addEventListener("pointerdown", onPointerDownOutside, true);
    window.addEventListener("resize", onViewportChange);
    window.addEventListener("scroll", onViewportChange, true);
    window.visualViewport?.addEventListener("resize", onViewportChange);
  }

  function close({ restoreFocus = false } = {}) {
    if (!open) return;
    open = false;
    if (activeCloseFn === close) activeCloseFn = null;
    trigger.setAttribute("aria-expanded", "false");
    trigger.removeAttribute("aria-activedescendant");

    if (popoverEl) {
      popoverEl.remove();
      popoverEl = null;
    }
    window.removeEventListener("keydown", onCaptureKeyDown, true);
    document.removeEventListener("pointerdown", onPointerDownOutside, true);
    window.removeEventListener("resize", onViewportChange);
    window.removeEventListener("scroll", onViewportChange, true);
    window.visualViewport?.removeEventListener("resize", onViewportChange);

    if (restoreFocus) trigger.focus();
  }

  trigger.addEventListener("click", (e) => {
    e.preventDefault();
    if (open) close({ restoreFocus: true });
    else openMenu();
  });

  trigger.addEventListener("keydown", (e) => {
    if (open) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp" || e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      openMenu();
    }
  });

  renderTriggerLabel();
  if (container) {
    container.innerHTML = "";
    container.appendChild(trigger);
  }

  return {
    el: trigger,
    getValue: () => currentValue,
    setValue: (nextVal) => {
      currentValue = String(nextVal ?? "");
      renderTriggerLabel();
    },
    setOptions: (nextOptions) => {
      currentOptions = Array.isArray(nextOptions) ? [...nextOptions] : [];
      renderTriggerLabel();
    },
    setDisabled: (disabled) => {
      trigger.disabled = Boolean(disabled);
      if (disabled && open) close({ restoreFocus: false });
    },
    isOpen: () => open,
    focus: () => trigger.focus(),
    close,
    destroy: () => {
      close({ restoreFocus: false });
      trigger.remove();
    },
  };
}
