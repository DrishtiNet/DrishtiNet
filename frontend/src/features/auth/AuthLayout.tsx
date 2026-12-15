/**
 * [INPUT]: depends on react, react-router-dom, framer-motion, lucide-react
 * [OUTPUT]: exports AuthShell layout route, AuthLayout card frame, Field input, and AuthButton submit control
 * [POS]: shared Mint-Pearl & SeaGreen authentication shell and soft-neumorphic stacked-label form primitives used across login, signup, and workspace settings
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
// DrishtiNet Mint-Pearl & SeaGreen auth page layout wrapper
import {
  Activity,
  ArrowRight,
  Database,
  Eye,
  EyeOff,
  Globe,
  Layers,
  Loader2,
  Server,
  ShieldCheck,
} from "lucide-react";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import { Suspense, useId, useState, type ButtonHTMLAttributes, type ComponentType, type ReactNode } from "react";
import { Link, useLocation, useOutlet } from "react-router-dom";

const EASE_OUT: [number, number, number, number] = [0.23, 1, 0.32, 1];

/** Card slide/fade variants; direction depends on which page we are heading to. */
const cardVariants = {
  enter: (dir: number) => ({ x: dir * 48, opacity: 0, scale: 0.96 }),
  center: {
    x: 0,
    opacity: 1,
    scale: 1,
    transition: { duration: 0.22, ease: EASE_OUT },
  },
  exit: (dir: number) => ({
    x: dir * -48,
    opacity: 0,
    scale: 0.96,
    transition: { duration: 0.14, ease: EASE_OUT },
  }),
};

/** Persistent shell for /login and /signup: brand panel stays put while the
 * card cross-slides between the two pages. Rendered as a layout route. */
export function AuthShell() {
  const { pathname } = useLocation();
  const outlet = useOutlet();
  const dir = pathname === "/signup" ? 1 : -1;
  return (
    <div className="flex min-h-screen overflow-x-hidden bg-canvas font-body text-ink-primary antialiased selection:bg-accent-500/15 selection:text-ink-primary">
      <BrandPanel />
      <main className="relative flex flex-1 items-center justify-center overflow-hidden p-4 sm:p-6">
        <MotionConfig reducedMotion="user">
          <AnimatePresence mode="wait" custom={dir}>
            <motion.div
              key={pathname}
              custom={dir}
              variants={cardVariants}
              initial="enter"
              animate="center"
              exit="exit"
              className="relative w-full max-w-md"
            >
              <Suspense fallback={null}>{outlet}</Suspense>
            </motion.div>
          </AnimatePresence>
        </MotionConfig>
      </main>
    </div>
  );
}

/** Card content shared by /login and /signup. */
export function AuthLayout({
  title,
  subtitle,
  children,
  footer,
}: {
  title: string;
  subtitle: string;
  children: ReactNode;
  footer: ReactNode;
}) {
  return (
    <>
      <div className="mb-6 flex justify-center lg:hidden">
        <Logo />
      </div>
      <div className="relative overflow-hidden rounded-2xl border border-hairline bg-surface-1 shadow-card">
        <div className="px-5 pb-2 pt-7 text-center sm:px-7 sm:pt-8">
          <h1 className="font-display text-display-md tracking-tight text-ink-primary">{title}</h1>
          <p className="mt-2 text-pretty text-body text-ink-secondary">{subtitle}</p>
        </div>
        <div className="px-5 pb-7 pt-6 sm:px-7 sm:pb-8">{children}</div>
      </div>
      <div className="mt-6 text-center text-body-sm text-ink-secondary">{footer}</div>
    </>
  );
}

function Logo() {
  return (
    <Link
      to="/"
      className="inline-flex min-h-[44px] items-center gap-2.5 transition-[transform,opacity] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:opacity-85 motion-safe:active:scale-[0.97]"
    >
      <span className="flex h-10 w-10 items-center justify-center rounded-xl border border-accent-border bg-accent-wash text-accent-400 shadow-card">
        <Activity className="h-5 w-5" aria-hidden="true" />
      </span>
      <span className="text-xl font-semibold tracking-tight text-ink-primary">
        Drishti
      </span>
    </Link>
  );
}

/* ------------------------------------------------------- left brand panel */

function BrandPanel() {
  return (
    <aside
      style={{ backgroundImage: "radial-gradient(circle at 18% 18%, #e4f8f0 0%, #f6faf8 48%, #fbfdfc 100%)" }}
      className="relative hidden w-[46%] flex-col justify-between overflow-hidden border-r border-hairline bg-surface-1 p-10 text-ink-primary lg:flex xl:w-[42%] xl:p-14"
    >
      <div className="relative z-10">
        <Logo />
      </div>

      <div className="relative z-10">
        <p className="max-w-md font-display text-display-lg leading-none tracking-tight text-ink-primary">
          Every breach
          <br />
          is a path.
        </p>
        <p className="mt-4 max-w-sm text-body-lg text-ink-secondary">
          Drishti maps the routes, prices the risk in dollars, and drafts the defensive fix.
        </p>
        <PathRail />
      </div>

      <p className="relative z-10 text-body-sm text-ink-muted">
        Defensive by design: Drishti maps and fixes, never attacks.
      </p>
    </aside>
  );
}

/** The signature element: the attacker's route, cut at the sign-in gate. */
function PathRail() {
  return (
    <div className="mt-10 space-y-2" aria-hidden="true">
      <RailNode icon={Globe} label="internet" sub="entry point" />
      <RailEdge />
      <RailNode icon={Server} label="web tier" sub="internet-facing" />
      <RailEdge />
      <RailNode icon={Layers} label="app tier" sub="lateral movement" />
      <RailEdge />
      <div className="flex items-center gap-4 rounded-xl border border-[#a5e3cb] bg-[#e4f8f0] px-4 py-3 shadow-card">
        <ShieldCheck className="h-5 w-5 shrink-0 text-[#156d49]" aria-hidden="true" />
        <span className="text-body-sm font-semibold tracking-wide text-[#156d49]">sign-in required</span>
      </div>
      <RailEdge />
      <RailNode icon={Database} label="crown jewel" sub="protected" />
    </div>
  );
}

function RailNode({
  icon: Icon,
  label,
  sub,
}: {
  icon: ComponentType<{ className?: string }>;
  label: string;
  sub: string;
}) {
  return (
    <div className="flex items-center gap-4 rounded-xl border border-hairline bg-surface-1 px-4 py-3 shadow-card">
      <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-accent-border bg-accent-wash text-accent-400">
        <Icon className="h-4 w-4" aria-hidden="true" />
      </span>
      <span className="text-body-sm font-medium text-ink-primary">{label}</span>
      <span className="ml-auto text-caption text-ink-muted">{sub}</span>
    </div>
  );
}

function RailEdge() {
  return (
    <svg className="ml-[30px] block h-5 w-0.5 overflow-visible" aria-hidden="true">
      <line
        x1="1"
        y1="0"
        x2="1"
        y2="20"
        stroke="#187a5b"
        strokeWidth="1.5"
        className="auth-dash"
      />
    </svg>
  );
}

/* ------------------------------------------------------------ form field */
/** Mint-Pearl & SeaGreen recessed soft-neumorphic field lifting cleanly on focus. */
export function Field({
  label,
  error,
  hint,
  className,
  ...input
}: {
  label: string;
  error?: string | null;
  hint?: string;
} & React.InputHTMLAttributes<HTMLInputElement>) {
  const id = useId();
  const [show, setShow] = useState(false);
  const isPassword = input.type === "password";
  const describedBy = error ? `${id}-error` : hint ? `${id}-hint` : undefined;
  const borderCls = error
    ? "border-[#be123c] bg-[#fff1f2]/50 focus:border-[#be123c] focus:bg-surface-1 focus:shadow-card focus:ring-4 focus:ring-[#be123c]/15"
    : "border-hairline bg-bg-inset shadow-inset focus:border-accent-500 focus:bg-surface-1 focus:shadow-card focus:ring-4 focus:ring-accent-500/15";

  return (
    <div className="space-y-1.5">
      <label
        htmlFor={id}
        className={`block text-[13px] font-medium ${error ? "text-[#be123c]" : "text-ink-secondary"}`}
      >
        {label}
      </label>
      <div className="relative">
        <input
          {...input}
          id={id}
          type={isPassword && show ? "text" : input.type}
          aria-invalid={error ? true : undefined}
          aria-describedby={describedBy}
          className={`neu-inset h-11 w-full rounded-lg border px-3.5 text-sm text-ink-primary placeholder:text-ink-muted outline-none transition-[background-color,border-color,box-shadow] duration-[160ms] [transition-timing-function:var(--ease-out)] ${
            isPassword ? "pr-11" : ""
          } ${borderCls} ${className ?? ""}`}
        />
        {isPassword && (
          <button
            type="button"
            aria-label={show ? "Hide password" : "Show password"}
            onClick={() => setShow((s) => !s)}
            className="absolute right-0 top-1/2 flex h-11 w-11 -translate-y-1/2 items-center justify-center rounded-lg text-ink-muted transition-[transform,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:text-ink-primary motion-safe:active:scale-[0.97]"
          >
            {show ? (
              <EyeOff className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Eye className="h-4 w-4" aria-hidden="true" />
            )}
          </button>
        )}
      </div>
      {error ? (
        <span id={`${id}-error`} className="block text-micro font-medium text-[#be123c]">
          {error}
        </span>
      ) : hint ? (
        <span id={`${id}-hint`} className="block text-micro text-ink-muted">
          {hint}
        </span>
      ) : null}
    </div>
  );
}

/* ------------------------------------------------------------ submit button */
/** Mint-Pearl & SeaGreen primary auth CTA button */
export function AuthButton({
  loading = false,
  children,
  disabled,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { loading?: boolean }) {
  return (
    <button
      {...rest}
      disabled={disabled || loading}
      className="group relative flex h-11 w-full items-center justify-center gap-2 rounded-lg bg-accent-500 text-button text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] transition-[background-color,transform,box-shadow] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:bg-accent-600 motion-safe:active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-2 focus-visible:ring-offset-surface-1 disabled:cursor-not-allowed disabled:opacity-55 disabled:active:scale-100"
    >
      {loading && <Loader2 className="h-5 w-5 animate-spin motion-reduce:animate-none" aria-hidden="true" />}
      {children}
      {!loading && (
        <ArrowRight className="h-4 w-4 transition-transform duration-[160ms] [transition-timing-function:var(--ease-out)] group-hover:translate-x-0.5 motion-reduce:transition-none" aria-hidden="true" />
      )}
    </button>
  );
}
