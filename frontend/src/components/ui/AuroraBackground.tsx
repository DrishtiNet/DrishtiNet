/**
 * [INPUT]: depends on framer-motion, clsx, and Tailwind light-theme tokens (canvas, ink-primary)
 * [OUTPUT]: exports AuroraBackground with subtle Mint-Pearl & SeaGreen atmospheric gradient
 * [POS]: decorative container wrapper; honors prefers-reduced-motion
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { motion, useReducedMotion } from "framer-motion";
import React, { ReactNode } from "react";
import clsx from "clsx";

interface AuroraBackgroundProps extends React.HTMLProps<HTMLDivElement> {
  children?: ReactNode;
  showRadialGradient?: boolean;
}

export const AuroraBackground = ({
  className,
  children,
  showRadialGradient = true,
  ...props
}: AuroraBackgroundProps) => {
  const prefersReducedMotion = useReducedMotion();

  return (
    <div
      className={clsx(
        "relative flex flex-col items-stretch justify-start bg-canvas text-ink-primary transition-colors",
        className
      )}
      {...props}
    >
      <div className="absolute inset-0 overflow-hidden pointer-events-none" aria-hidden="true">
        <div
          className={clsx(
            "filter blur-[48px] opacity-40 will-change-transform",
            "absolute inset-0 w-[200%] h-full",
            "bg-[linear-gradient(100deg,rgba(118,222,192,0.20)_10%,rgba(246,250,248,0.65)_38%,rgba(69,181,146,0.10)_62%,rgba(165,227,203,0.22)_85%)]",
            "[background-size:200%,_200%]",
            showRadialGradient &&
              "[mask-image:radial-gradient(ellipse_at_50%_0%,black_30%,transparent_72%)]"
          )}
        >
          <motion.div
            initial={{ backgroundPosition: "0% 50%" }}
            animate={
              prefersReducedMotion
                ? { backgroundPosition: "0% 50%" }
                : { backgroundPosition: ["0% 50%", "100% 50%", "0% 50%"] }
            }
            transition={
              prefersReducedMotion
                ? { duration: 0 }
                : { duration: 18, ease: "linear", repeat: Infinity }
            }
            className="w-full h-full absolute inset-0"
            style={{
              backgroundImage: `url("data:image/svg+xml,%3Csvg viewBox='0 0 200 200' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='noiseFilter'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.8' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23noiseFilter)'/%3E%3C/svg%3E")`,
              opacity: 0.06,
            }}
          />
        </div>
      </div>
      {children}
    </div>
  );
};
