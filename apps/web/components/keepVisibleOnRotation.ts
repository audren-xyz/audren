// A change from stacked to side-by-side content can leave the reader on a
// different section. Only follow a target that was in view before rotation.
export function keepVisibleOnRotation(
  targets: readonly Element[],
  current: (visible: ReadonlySet<Element>) => Element | null = () => targets[0],
  block: ScrollLogicalPosition = "start",
) {
  const visible = new Set<Element>();
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (entry.isIntersecting) visible.add(entry.target);
      else visible.delete(entry.target);
    }
  });
  targets.forEach((target) => observer.observe(target));
  const orientation = window.matchMedia("(orientation: landscape)");
  let frame = 0;
  function reposition() {
    const target = current(visible);
    if (!target || !visible.has(target)) return;
    // WebKit fires the orientation event before the new layout settles.
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => target.scrollIntoView({ block, behavior: "instant" }));
    });
  }
  orientation.addEventListener("change", reposition);
  return () => {
    observer.disconnect();
    orientation.removeEventListener("change", reposition);
    cancelAnimationFrame(frame);
  };
}
