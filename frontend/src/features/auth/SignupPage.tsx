/**
 * [INPUT]: depends on useAuth from ../../auth, ApiError from ../../api/client, AuthLayout components
 * [OUTPUT]: exports SignupPage component for organization workspace registration
 * [POS]: view for /signup route
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
// DrishtiNet user registration page
import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { ApiError } from "../../api/client";
import { useAuth } from "../../auth";
import { AuthButton, AuthLayout, Field } from "./AuthLayout";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function SignupPage() {
  const { user, register } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: "", email: "", password: "", org_name: "" });
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (user) return <Navigate to="/app" replace />;

  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) =>
    setForm((f) => ({ ...f, [k]: e.target.value }));

  const validate = (): boolean => {
    const errs: Record<string, string> = {};
    if (!form.name.trim()) errs.name = "Your name is required.";
    if (!EMAIL_RE.test(form.email)) errs.email = "Enter a valid email address.";
    if (form.password.length < 8) errs.password = "At least 8 characters.";
    if (!form.org_name.trim()) errs.org_name = "Organization name is required.";
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!validate()) return;
    setBusy(true);
    try {
      await register(form);
      navigate("/app");
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 409
          ? "An account with this email already exists. Try signing in instead."
          : "Couldn't create the account. Check that the server is reachable.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout
      title="Create your workspace"
      subtitle="Set up your organization and first admin account."
      footer={
        <>
          Already have an account?{" "}
          <Link to="/login" className="font-semibold text-accent-400 hover:text-ink-primary hover:underline">
            Sign in
          </Link>
        </>
      }
    >
      <form onSubmit={submit} className="space-y-4" noValidate>
        <Field
          label="Your name"
          autoComplete="name"
          autoFocus
          placeholder="Ada Lovelace"
          value={form.name}
          onChange={set("name")}
          error={fieldErrors.name}
        />
        <Field
          label="Work email"
          type="email"
          autoComplete="email"
          placeholder="you@company.com"
          value={form.email}
          onChange={set("email")}
          error={fieldErrors.email}
        />
        <Field
          label="Password"
          type="password"
          autoComplete="new-password"
          placeholder="••••••••"
          hint="At least 8 characters."
          value={form.password}
          onChange={set("password")}
          error={fieldErrors.password}
        />
        <Field
          label="Organization name"
          placeholder="NewCo Security"
          hint="Creates a new workspace. You'll be its first admin."
          value={form.org_name}
          onChange={set("org_name")}
          error={fieldErrors.org_name}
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
            Create account
          </AuthButton>
        </div>
      </form>
    </AuthLayout>
  );
}
