export default function () {
  const selectionKeys = new Set(["ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Enter", " "]);
  let selectionFrame = 0;
  let focusFrame = 0;

  function closeAfterSelection(event) {
    if (event.type === "keydown" && !selectionKeys.has(event.key)) return;
    if (!(event.target instanceof Element) || !event.target.closest(".st-key-current_page label") || selectionFrame) {
      return;
    }

    // Let the radio handle the selection before using Streamlit's animated close button.
    selectionFrame = requestAnimationFrame(() => {
      selectionFrame = 0;
      const closeButton = document.querySelector('[data-testid="stSidebarCollapseButton"] button');
      if (!closeButton) return;
      closeButton.click();
      focusFrame = requestAnimationFrame(() => {
        focusFrame = 0;
        document.querySelector('[data-testid="stExpandSidebarButton"]')?.focus({ preventScroll: true });
      });
    });
  }

  document.addEventListener("click", closeAfterSelection, true);
  document.addEventListener("keydown", closeAfterSelection, true);
  return () => {
    document.removeEventListener("click", closeAfterSelection, true);
    document.removeEventListener("keydown", closeAfterSelection, true);
    cancelAnimationFrame(selectionFrame);
    cancelAnimationFrame(focusFrame);
  };
}
