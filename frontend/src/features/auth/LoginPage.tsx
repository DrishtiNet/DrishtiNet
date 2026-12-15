/**
 * [INPUT]: depends on React state, React Router navigation, useAuth, ApiError, and AuthLayout components
 * [OUTPUT]: exports LoginPage for sign-in with user-entered credentials
 * [POS]: view for /login route
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
// DrishtiNet user login page
import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { ApiError } from "../../api/client";
import { useAuth } from "../../auth";
import { AuthButton, AuthLayout, Field } from "./AuthLayout";

export function LoginPage() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/app" replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!email || !password) {
      setError("Enter your email and password.");
      return;
    }
    setBusy(true);
    try {
      await login(email, password);
      navigate("/app");
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 401
          ? "Invalid email or password."
          : "Couldn't sign in. Check that the server is reachable.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout
      title="Sign in"
      subtitle="Welcome back. Your attack surface is waiting."
      footer={
        <>
          New to Drishti?{" "}
          <Link to="/signup" className="font-semibold text-accent-400 hover:text-ink-primary hover:underline">
            Create an account
          </Link>
        </>
      }
    >
      <form onSubmit={submit} className="space-y-4" noValidate>
        <Field
          label="Email"
          type="email"
          autoComplete="email"
          autoFocus
          placeholder="you@company.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <Field
          label="Password"
          type="password"
          autoComplete="current-password"
          placeholder="••••••••"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {error && (
          <div
            role="alert"
            className="rounded-xl border border-[#fecdd3] bg-[#fff1f2] px-4 py-3 text-sm font-medium text-[#be123c]"
          >
            {error}
          </div>
        )}
        <div className="pt-1">
          <AuthButton type="submit" loading={busy}>
            Sign in
          </AuthButton>
        </div>
      </form>
    </AuthLayout>
  );
}
