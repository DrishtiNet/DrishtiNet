/**
 * [INPUT]: depends on framer-motion and EvilEye from @/components/ui/EvilEye plus landing-cinema.css
 * [OUTPUT]: exports EntryAnimation (named and default) with Mint-Pearl theme and reduced-motion bypass
 * [POS]: optional entry curtain wrapper preserving existing API contract
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import React, { useState, useEffect, useCallback } from "react";
import { motion, AnimatePresence, MotionConfig, useReducedMotion } from "framer-motion";
import EvilEye from "@/components/ui/EvilEye";
import "./landing-cinema.css";

interface EntryAnimationProps {
  children: React.ReactNode;
  forcePlay?: boolean;
  onFinish?: () => void;
}

export function EntryAnimation({ children, forcePlay = false, onFinish }: EntryAnimationProps) {
  const prefersReducedMotion = useReducedMotion();
  const [showSplash, setShowSplash] = useState(() => !prefersReducedMotion || forcePlay);

  useEffect(() => {
    if (forcePlay) {
      setShowSplash(true);
    } else if (prefersReducedMotion) {
      setShowSplash(false);
      onFinish?.();
    }
  }, [forcePlay, prefersReducedMotion, onFinish]);

  const handleDismiss = useCallback(() => {
    setShowSplash(false);
    onFinish?.();
  }, [onFinish]);

  // Escape key dismisses the entry curtain immediately
  useEffect(() => {
    if (!showSplash) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        handleDismiss();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [showSplash, handleDismiss]);

  // Auto-finish after 1.85s unless already dismissed
  useEffect(() => {
    if (!showSplash) return;
    const timer = setTimeout(() => {
      handleDismiss();
    }, 1850);
    return () => clearTimeout(timer);
  }, [showSplash, handleDismiss]);

  return (
    <MotionConfig reducedMotion="user">
      <AnimatePresence>
        {showSplash && (
          <motion.div
            key="evileye-splash"
            role="dialog"
            aria-modal="true"
            aria-label="Drishti introductory sequence"
            className="sleek-entry-curtain"
            initial={{ opacity: 1 }}
            exit={
              prefersReducedMotion
                ? { opacity: 0, transition: { duration: 0.1 } }
                : {
                    opacity: 0,
                    scale: 0.98,
                    transition: { duration: 0.25, ease: [0.23, 1, 0.32, 1] },
                  }
            }
          >
            {/* WebGL EvilEye Canvas tuned for Mint-Pearl and SeaGreen */}
            <div className="absolute inset-0 z-0 flex items-center justify-center pointer-events-none">
              <EvilEye
                eyeColor="#187a5b"
                backgroundColor="#f2f7f5"
                intensity={1.15}
                pupilSize={0.58}
                irisWidth={0.26}
                glowIntensity={0.22}
                scale={0.9}
                noiseScale={1.05}
                pupilFollow={1.0}
                flameSpeed={0.8}
              />
            </div>

            {/* Overlay Typography & Brand Header */}
            <div className="relative z-10 flex flex-col items-center justify-end h-full max-h-[82vh] pb-24 text-center pointer-events-none">
              <motion.div
                initial={{ opacity: 0, scale: 0.96 }}
                animate={{ opacity: 1, scale: 1 }}
                transition={{ duration: 0.24, ease: [0.23, 1, 0.32, 1] }}
                className="flex flex-col items-center px-6 py-4 rounded-[14px] bg-[#fbfdfc]/92 border border-[#bfd1ca] shadow-card"
              >
                <h1 className="text-[36px] font-extrabold tracking-[0.28em] uppercase text-[#0f211d] font-display flex items-center justify-center pl-[0.28em] mb-2">
                  <span className="sleek-shimmer-text">DRISHTI</span>
                </h1>

                <p className="text-[14px] font-medium tracking-[0.04em] text-[#2d4640]">
                  See the invisible. Price the risk.
                </p>
              </motion.div>
            </div>

            {/* Accessible skip button */}
            <button
              type="button"
              onClick={handleDismiss}
              className="sleek-skip-hint pointer-events-auto"
              aria-label="Skip intro animation"
            >
              Skip intro (Esc)
            </button>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Page Content */}
      <motion.div
        initial={{ opacity: 0, y: 4 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.24, ease: [0.23, 1, 0.32, 1] }}
      >
        {children}
      </motion.div>
    </MotionConfig>
  );
}

export default EntryAnimation;
