/**
 * [INPUT]: depends on react, react-router-dom, @tanstack/react-query, lucide-react, AuthProvider, ErrorBoundary, ToastHost, route chunks
 * [OUTPUT]: exports root App router and query provider configuration
 * [POS]: top-level React application entry routing public landing, auth shell, and protected console
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
// DrishtiNet root provider and router setup
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { Suspense, lazy } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./auth";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ToastHost } from "./components/Toast";

// Code-split the heavy halves: the public marketing page, the auth pages, and
// the authed app (React Flow, Recharts, feature code) load only when their
// route does.
const Landing = lazy(() => import("./features/landing/Landing"));
const LoginPage = lazy(() =>
  import("./features/auth/LoginPage").then((m) => ({ default: m.LoginPage }))
);
const SignupPage = lazy(() =>
  import("./features/auth/SignupPage").then((m) => ({ default: m.SignupPage }))
);
const AuthShell = lazy(() =>
  import("./features/auth/AuthLayout").then((m) => ({ default: m.AuthShell }))
);
const ProtectedApp = lazy(() => import("./ProtectedApp"));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 5_000 },
  },
});

function RouteFallback() {
  return (
    <div
      role="status"
      aria-label="Loading workspace"
      className="flex min-h-screen items-center justify-center gap-2 bg-canvas text-ink-muted"
    >
      <Loader2 className="h-5 w-5 animate-spin motion-reduce:animate-none" aria-hidden="true" />
      <span className="sr-only">Loading workspace</span>
    </div>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthProvider>
          <Suspense fallback={<RouteFallback />}>
            <ErrorBoundary>
              <Routes>
                <Route path="/" element={<Landing />} />
                <Route element={<AuthShell />}>
                  <Route path="/login" element={<LoginPage />} />
                  <Route path="/signup" element={<SignupPage />} />
                </Route>
                <Route path="/app/*" element={<ProtectedApp />} />
                <Route path="*" element={<Navigate to="/" replace />} />
              </Routes>
            </ErrorBoundary>
          </Suspense>
          <ToastHost />
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
