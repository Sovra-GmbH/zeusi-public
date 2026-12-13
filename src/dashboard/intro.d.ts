// Types of intro.js (plain JS: it is served to the browser as is; tests import it).
export interface IntroStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}
export interface IntroFocusable {
  focus(): void;
}
export interface IntroButton extends IntroFocusable {
  hidden: boolean;
  disabled: boolean;
  addEventListener(type: 'click', listener: () => void): void;
}
export interface IntroKey {
  key: string;
  target: unknown;
  altKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  preventDefault(): void;
}
export interface IntroDialog {
  open: boolean;
  dataset: Record<string, string | undefined>;
  showModal(): void;
  close(): void;
  addEventListener(type: 'keydown', listener: (e: IntroKey) => void): void;
  addEventListener(type: 'close', listener: () => void): void;
}
export interface IntroUi {
  dialog: IntroDialog;
  panels: Array<{ hidden: boolean }>;
  headings: IntroFocusable[];
  step: { textContent: string | null };
  back: IntroButton;
  next: IntroButton;
  done: IntroButton;
  skip: IntroButton;
}
export interface Intro {
  open(from?: IntroFocusable | null): void;
  isOpen(): boolean;
  at(): number;
  openOnFirstVisit(): boolean;
}
export const INTRO_SEEN_KEY: string;
export function browserStorage(): IntroStorage | null;
export function firstVisit(storage: IntroStorage | null | undefined): boolean;
export function rememberSeen(storage: IntroStorage | null | undefined): boolean;
/** `storage` defaults to browserStorage() (app.js passes none); null means "no storage" (never opens by itself). */
export function createIntro(ui: IntroUi, storage?: IntroStorage | null): Intro;
