/**
 * [INPUT]: Uses the system appearance, namespaced renderer preferences and typed workspace destinations.
 * [OUTPUT]: Provides workspace appearance settings and links to existing native-scoped controls.
 * [POS]: Stores presentation preferences only. Runtime, monitoring and provider authority stay with their existing views.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { ChevronRight, Laptop, Moon, Sun } from "lucide-react";
import { useState, useSyncExternalStore } from "react";
import { workspaceViews, type WorkspaceDestination } from "./workspaceViews";

const appearanceKey = "drishtinet.desktop.appearance";
const sidebarKey = "drishtinet.desktop.sidebarCollapsed";
const darkQuery = "(prefers-color-scheme: dark)";

const appearanceOptions = [
  { value: "system", label: "System", Icon: Laptop },
  { value: "light", label: "Light", Icon: Sun },
  { value: "dark", label: "Dark", Icon: Moon },
] as const;
type Appearance = (typeof appearanceOptions)[number]["value"];

function readPreference(key: string) {
  try { return localStorage.getItem(key); } catch { return null; }
}

function savePreference(key: string, value: string) {
  try { localStorage.setItem(key, value); } catch { /* The session can still apply the preference. */ }
}

function subscribeSystemAppearance(change: () => void) {
  const media = window.matchMedia?.(darkQuery);
  media?.addEventListener("change", change);
  return () => media?.removeEventListener("change", change);
}

function prefersDark() {
  return window.matchMedia?.(darkQuery)?.matches === true;
}

export function useWorkspacePreferences() {
  const [appearance, setAppearance] = useState<Appearance>(() => {
    const saved = readPreference(appearanceKey);
    return saved === "light" || saved === "dark" ? saved : "system";
  });
  const [collapsed, setCollapsed] = useState(() => readPreference(sidebarKey) === "true");
  const systemDark = useSyncExternalStore(subscribeSystemAppearance, prefersDark, () => false);

  function changeAppearance(value: Appearance) {
    setAppearance(value);
    savePreference(appearanceKey, value);
  }

  function toggleSidebar() {
    const next = !collapsed;
    setCollapsed(next);
    savePreference(sidebarKey, String(next));
  }

  return { appearance, changeAppearance, collapsed, toggleSidebar, theme: appearance === "system" ? systemDark ? "dark" : "light" : appearance };
}

export function WorkspaceSettings({ appearance, onChange, onOpen }: {
  appearance: Appearance;
  onChange: (value: Appearance) => void;
  onOpen: (destination: WorkspaceDestination) => void;
}) {
  const links = [
    { destination: workspaceViews.devices, detail: "Enroll a device and review separate monitoring approvals." },
    { destination: workspaceViews.aiSettings, detail: "Configure optional local and hosted providers." },
    { destination: workspaceViews.intelligence, detail: "Inspect the served model, collection scope and privacy policy." },
    { destination: workspaceViews.files, detail: "Import captures, export reports and create protected backups." },
    { destination: workspaceViews.recovery, detail: "Inspect restore options and select the next workspace." },
    { destination: workspaceViews.diagnostics, detail: "Check local engine, storage and retention status." },
  ];
  return (
    <div className="workspace-settings">
      <section className="workspace-settings-section" aria-labelledby="appearance-heading">
        <h2 id="appearance-heading">Appearance</h2>
        <fieldset className="workspace-appearance-options">
          <legend className="sr-only">Workspace appearance</legend>
          {appearanceOptions.map(({ value, label, Icon }) => (
            <label key={value}>
              <input className="sr-only" type="radio" name="workspace-appearance" value={value}
                checked={appearance === value} onChange={() => onChange(value)} />
              <span><Icon size={17} aria-hidden="true" /> {label}</span>
            </label>
          ))}
        </fieldset>
      </section>
      <section className="workspace-settings-section" aria-labelledby="workspace-settings-heading">
        <h2 id="workspace-settings-heading">Workspace</h2>
        <ul className="workspace-settings-links">
          {links.map(({ destination, detail }) => (
            <li key={destination.id}>
              <button type="button" onClick={() => onOpen(destination)}>
                <destination.icon size={17} aria-hidden="true" />
                <span><strong>{destination.label}</strong><span>{detail}</span></span>
                <ChevronRight size={16} aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      </section>
      <section className="workspace-settings-section" aria-labelledby="about-heading">
        <h2 id="about-heading">About DrishtiNet</h2>
        <p>Workspace storage is local. Monitoring and provider requests use their own native approvals.</p>
      </section>
    </div>
  );
}
