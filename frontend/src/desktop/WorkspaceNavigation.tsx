/**
 * [INPUT]: Uses the current platform route inventory and the shell's selection callback.
 * [OUTPUT]: Displays a collapsible desktop sidebar or a keyboard-operated compact disclosure.
 * [POS]: Routes workspace navigation without reading evidence or sending native commands.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { ChevronDown, PanelLeft, PanelLeftClose, PanelLeftOpen } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { workspaceGroups, type WorkspaceDestination } from "./workspaceViews";

export function WorkspaceNavigation({ view, onSelect, collapsed, onToggleCollapsed }: {
  view: WorkspaceDestination;
  onSelect: (view: WorkspaceDestination) => void;
  collapsed: boolean;
  onToggleCollapsed: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const disclosure = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!expanded) return;
    function dismiss(event: KeyboardEvent) {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      event.preventDefault();
      setExpanded(false);
      disclosure.current?.focus();
    }
    const wide = window.matchMedia?.("(min-width: 768px)");
    function resize(event: MediaQueryListEvent) {
      if (event.matches) setExpanded(false);
    }
    window.addEventListener("keydown", dismiss);
    wide?.addEventListener("change", resize);
    return () => {
      window.removeEventListener("keydown", dismiss);
      wide?.removeEventListener("change", resize);
    };
  }, [expanded]);

  const ToggleIcon = collapsed ? PanelLeftOpen : PanelLeftClose;
  const toggleLabel = collapsed ? "Expand sidebar" : "Collapse sidebar";
  return (
    <aside className="workspace-sidebar" data-collapsed={collapsed || undefined}>
      <button ref={disclosure} type="button" className="workspace-mobile-nav md:hidden"
        aria-label={`${view.label}, workspace sections`} aria-expanded={expanded} aria-controls="workspace-sections"
        onClick={() => setExpanded(!expanded)}>
        <PanelLeft size={16} aria-hidden="true" />
        <span>{view.label}</span>
        <ChevronDown size={15} aria-hidden="true" className={expanded ? "rotate-180" : undefined} />
      </button>
      <nav id="workspace-sections" aria-label="Workspace views" className={expanded ? "grid" : "hidden md:grid"}>
        {workspaceGroups.map(({ label, items }) => (
          <div key={label} role={label ? "group" : undefined} aria-label={label || undefined} className="workspace-nav-group">
            {label && <p aria-hidden="true" className="workspace-nav-group-label">{label}</p>}
            {items.map((item) => (
              <button key={item.id} type="button" className="workspace-route" aria-label={item.label}
                aria-current={view.id === item.id ? "page" : undefined} aria-controls="workspace-view"
                title={collapsed ? item.label : undefined} onClick={() => {
                  onSelect(item);
                  if (expanded) {
                    setExpanded(false);
                    disclosure.current?.focus();
                  }
                }}>
                <item.icon size={16} aria-hidden="true" />
                <span className="workspace-route-label">{item.label}</span>
              </button>
            ))}
          </div>
        ))}
      </nav>
      <button type="button" className="workspace-sidebar-toggle workspace-icon-button hidden md:inline-flex"
        aria-label={toggleLabel} title={toggleLabel} aria-pressed={collapsed} onClick={onToggleCollapsed}>
        <ToggleIcon size={16} aria-hidden="true" />
        <span className="workspace-route-label">{toggleLabel}</span>
      </button>
    </aside>
  );
}
