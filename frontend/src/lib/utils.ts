/**
 * [INPUT]: clsx, tailwind-merge
 * [OUTPUT]: exports cn utility function for tailwind class composition
 * [POS]: shared CSS class merging utility
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
