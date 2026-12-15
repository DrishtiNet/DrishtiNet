/**
 * [INPUT]: Receives the active desktop view, readiness, generation and main landmark.
 * [OUTPUT]: Tracks displaced keyboard focus and restores the same control when it becomes available.
 * [POS]: DesktopApp cancels restoration on navigation. A scoped observer waits for the reconnected view to render its control.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useCallback, useLayoutEffect, useRef, type FocusEvent, type RefObject } from "react";

type ViewFocus = {
  element: HTMLElement;
  view: string;
  generation: number | null;
  scope: HTMLElement | null;
  section: string | null;
};

function sectionLabel(control: HTMLElement) {
  return control.closest("section[aria-label]")?.getAttribute("aria-label") ?? null;
}

function matchingControl({ element, scope, section }: ViewFocus) {
  if (!scope?.isConnected) return null;
  if (scope.contains(element)) return element;
  if (element.id) {
    const match = document.getElementById(element.id);
    return match?.localName === element.localName && scope.contains(match) ? match : null;
  }
  const name = (control: HTMLElement) => control.getAttribute("aria-label")
    ?? (control.tagName === "BUTTON" ? control.textContent?.trim() : null);
  const label = name(element);
  if (!label) return null;
  const matches = Array.from(scope.querySelectorAll<HTMLElement>(element.localName))
    .filter((control) => name(control) === label && sectionLabel(control) === section && !control.closest("[hidden]"));
  return matches.length === 1 ? matches[0] : null;
}

export function useWorkspaceFocus(content: RefObject<HTMLElement>, view: string, ready: boolean, generation: number | null) {
  const focusedControl = useRef<ViewFocus | null>(null);
  const interruptedFocus = useRef<ViewFocus | null>(null);

  const observer = useRef<MutationObserver | null>(null);

  const cancelRestoration = useCallback(() => {
    observer.current?.disconnect();
    observer.current = null;
    interruptedFocus.current = null;
  }, []);

  function trackFocus({ target }: FocusEvent<HTMLElement>) {
    cancelRestoration();
    focusedControl.current = {
      element: target, view, generation: ready ? generation : null,
      scope: target.closest("main") ?? target.closest("header"), section: sectionLabel(target),
    };
  }

  useLayoutEffect(() => {
    const main = content.current;
    if (!main) return;
    const pending = interruptedFocus.current;
    if (pending && (pending.view !== view || (generation !== null && pending.generation !== generation))) {
      cancelRestoration();
    } else if (pending && ready && pending.generation === generation && pending.scope?.isConnected) {
      const restoreWhenAvailable = () => {
        if (pending !== interruptedFocus.current || document.activeElement !== main) {
          cancelRestoration();
          return;
        }
        const target = matchingControl(pending);
        if (target && !target.matches(":disabled") && !target.closest("[hidden]")) {
          cancelRestoration();
          target.focus({ preventScroll: true });
        }
      };
      restoreWhenAvailable();
      if (interruptedFocus.current) {
        observer.current = new MutationObserver(restoreWhenAvailable);
        observer.current.observe(pending.scope, { subtree: true, childList: true, characterData: true, attributes: true,
          attributeFilter: ["disabled", "hidden", "aria-label", "id"] });
      }
    }
    const focused = focusedControl.current;
    if (focused && (!focused.element.isConnected || focused.element.closest("[hidden]") || focused.element.matches(":disabled"))
      && (document.activeElement === document.body || document.activeElement === focused.element)) {
      main.focus({ preventScroll: true });
      if (!ready && focused.generation !== null && focused.view === view
        && (generation === null || focused.generation === generation)) interruptedFocus.current = focused;
    }
    return () => observer.current?.disconnect();
  }, [cancelRestoration, content, ready, generation, view]);

  return { trackFocus, cancelRestoration };
}
