/// <reference types="vitest/config" />
/**
 * [INPUT]: Reads Vite's mode, the native build platform, and the developer API proxy setting.
 * [OUTPUT]: Supplies the developer configuration or the desktop entry with its platform flag and CSP.
 * [POS]: Keeps legacy REST and auth code outside the desktop release bundle.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import path from "node:path";
import react from "@vitejs/plugin-react";
import { defineConfig, type UserConfig } from "vite";

const isNativeWindows = process.platform === "win32";
const ipcSources = isNativeWindows ? "ipc: http://ipc.localhost" : "ipc:";
const desktopCsp = `default-src 'none'; script-src 'self'; style-src 'self'; connect-src ${ipcSources}; img-src data:; base-uri 'none'; form-action 'none'`;
const desktopDocument = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta http-equiv="Content-Security-Policy" content="${desktopCsp}" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link rel="icon" href="data:," />
    <title>DrishtiNet</title>
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/src/desktop/DesktopApp.tsx"></script>
  </body>
</html>
`;

function developerConfig(): UserConfig {
  // In Docker the server host differs; locally the FastAPI dev server is :8000.
  const apiTarget = process.env.VITE_API_PROXY ?? "http://127.0.0.1:8000";
  const proxy = {
    "/api": { target: apiTarget, changeOrigin: true },
    "/health": { target: apiTarget, changeOrigin: true },
  };

  return {
    plugins: [react()],
    resolve: {
      alias: {
        "@": path.resolve(__dirname, "./src"),
      },
    },
    build: {
      // The app half (React Flow + Recharts) is a single lazy chunk behind
      // /app/*. Manual vendor chunks can make the entry import them eagerly.
      chunkSizeWarningLimit: 700,
    },
    server: { host: true, port: 5173, proxy },
    // The Docker web image serves the legacy browser bundle with this proxy.
    preview: { host: true, port: 5173, allowedHosts: true, proxy },
    test: {
      environment: "jsdom",
      globals: true,
      setupFiles: ["./src/test-setup.ts"],
    },
  };
}

export default defineConfig(({ mode, command, isPreview }) => {
  if (mode !== "desktop-release") return developerConfig();
  if (command === "serve" && !isPreview) {
    throw new Error("Build the desktop-release renderer before previewing it");
  }

  return {
    appType: "mpa",
    define: { "import.meta.env.DRISHTI_WINDOWS_TESTER": JSON.stringify(String(isNativeWindows)) },
    envPrefix: [],
    publicDir: false,
    build: { outDir: "build/desktop-release", modulePreload: false },
    preview: { host: "127.0.0.1" },
    plugins: [react(), {
      name: "drishti-desktop-document",
      transformIndexHtml: {
        order: "pre",
        handler: () => desktopDocument,
      },
    }],
  };
});
