/**
 * [INPUT]: Uses the platform-filtered workspace destinations and a shell navigation callback.
 * [OUTPUT]: Shows searchable workspace destinations with keyboard and pointer selection.
 * [POS]: Provides local view navigation without accessing workspace evidence or native commands.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { ArrowUpRight, Search, X } from "lucide-react";
import { useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";
import { availableViews, type WorkspaceDestination } from "./workspaceViews";

export function WorkspaceCommandPalette({ onSelect, onDismiss }: {
  onSelect: (destination: WorkspaceDestination) => void;
  onDismiss: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const heading = useId();
  const list = useId();
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const matches = availableViews.filter(({ label, group, keywords }) => {
    const corpus = `${label} ${group} ${keywords}`.toLowerCase();
    return terms.every((term) => corpus.includes(term));
  });

  useLayoutEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (typeof element.showModal === "function") element.showModal();
    else element.open = true;
    input.current?.focus();
    return () => { if (element.open && typeof element.close === "function") element.close(); };
  }, []);

  function closeDialog() {
    if (typeof dialog.current?.close === "function") dialog.current.close();
  }

  function dismiss() {
    closeDialog();
    onDismiss();
  }

  function choose(destination: WorkspaceDestination) {
    closeDialog();
    onSelect(destination);
  }

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing) return;
    if (event.key === "Escape") {
      event.preventDefault();
      dismiss();
      return;
    }
    if (!matches.length) return;
    if (event.key === "Enter") {
      event.preventDefault();
      choose(matches[selected]);
      return;
    }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const delta = event.key === "ArrowDown" ? 1 : -1;
      const index = (selected + delta + matches.length) % matches.length;
      setSelected(index);
      document.getElementById(`${list}-${matches[index].id}`)?.scrollIntoView?.({ block: "nearest" });
    }
  }

  return (
    <dialog ref={dialog} aria-labelledby={heading} className="workspace-command-dialog"
      onCancel={(event) => { event.preventDefault(); dismiss(); }}
      onClick={(event) => { if (event.currentTarget === event.target) dismiss(); }}>
      <div className="workspace-command-content">
        <h2 id={heading} className="sr-only">Find a workspace view</h2>
        <div className="workspace-command-input">
          <Search size={18} aria-hidden="true" />
          <input ref={input} type="text" role="combobox" aria-label="Search workspace views"
            aria-autocomplete="list" aria-expanded={matches.length > 0} aria-controls={list}
            aria-activedescendant={matches[selected] ? `${list}-${matches[selected].id}` : undefined}
            placeholder="Search workspace views…" value={query} maxLength={100} onKeyDown={onKeyDown}
            onChange={(event) => { setQuery(event.currentTarget.value); setSelected(0); }} />
          <button type="button" className="workspace-icon-button" aria-label="Close search" onClick={dismiss}>
            <X size={16} aria-hidden="true" />
          </button>
        </div>
        {!matches.length && <p className="workspace-command-empty" role="status">No matching workspace views.</p>}
        <ul id={list} role="listbox" aria-label="Workspace destinations" className="workspace-command-results" hidden={!matches.length}>
          {matches.map((destination, index) => (
            <li key={destination.id} id={`${list}-${destination.id}`} role="option" aria-selected={index === selected}
              onPointerMove={() => setSelected(index)} onMouseDown={(event) => event.preventDefault()}
              onClick={() => choose(destination)}>
              <destination.icon size={16} aria-hidden="true" />
              <span>{destination.label}</span>
              <span className="workspace-command-group">{destination.group}</span>
              <ArrowUpRight size={14} aria-hidden="true" />
            </li>
          ))}
        </ul>
        <div className="workspace-command-footer"><kbd>↑</kbd> <kbd>↓</kbd> Navigate <kbd>Enter</kbd> Open</div>
      </div>
    </dialog>
  );
}
