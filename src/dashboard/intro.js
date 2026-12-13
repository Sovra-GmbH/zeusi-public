// The dashboard's first-run intro (docs/plans/2026-12-08-what-zeusi-is.md KTD4, KTD5). The shell renders the dialog
// and its panels (src/dashboard-pages.ts introDialog: the copy comes from src/about.ts and is escaped there); this
// module only opens it, steps through it, moves focus, and remembers that this browser has seen it. No copy, no fetch,
// no import, and no DOM work of its own: app.js hands it the elements, and test/dashboard-intro.test.ts runs it
// against fakes.
//
// The one thing it keeps in the browser: the flag INTRO_SEEN_KEY = '1' in this origin's local storage. Never note data,
// a login or a workspace. The storage never leaves this module: createIntro reads it itself, and app.js imports only
// createIntro (test/dashboard-intro.test.ts bans the word browserStorage and every Storage method in the other files).

export const INTRO_SEEN_KEY = 'zeusi:intro-seen:v1';

/** This browser's storage, or null when the browser blocks it (reading the property itself can throw). */
export function browserStorage() {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

/** True when this browser has not seen the intro yet. Unreadable or blocked storage: false. */
export function firstVisit(storage) {
  try {
    return storage !== null && storage !== undefined && storage.getItem(INTRO_SEEN_KEY) !== '1';
  } catch {
    return false;
  }
}

/** Remember that this browser has seen the intro. True when it was kept; false when storage is blocked or full. */
export function rememberSeen(storage) {
  try {
    if (storage === null || storage === undefined) return false;
    storage.setItem(INTRO_SEEN_KEY, '1');
    return true;
  } catch {
    return false;
  }
}

/**
 * The controller over the shell's intro markup. `ui`:
 *   dialog                  the <dialog> (showModal / close; Escape closes it natively: its cancel, then close event)
 *   panels                  the panel sections, in order
 *   headings                each panel's heading (tabindex="-1"), in the same order
 *   step                    the "n of N" text
 *   back, next, done, skip  its buttons
 * `storage`: this browser's local storage, read here (app.js passes none, so no other file holds it); tests pass a fake.
 *
 * It opens by itself only on this browser's first visit, and only once it has remembered that visit: storage that
 * cannot keep the flag would show it on every visit, so then only the "What is Zeusi?" button opens it.
 */
export function createIntro(ui, storage = browserStorage()) {
  const last = ui.panels.length - 1;
  let at = 0;
  let opener = null;

  function show(i) {
    at = Math.min(last, Math.max(0, i));
    ui.panels.forEach((p, k) => {
      p.hidden = k !== at;
    });
    ui.step.textContent = `${at + 1} of ${ui.panels.length}`;
    ui.dialog.dataset.step = String(at);
    ui.back.disabled = at === 0;
    ui.next.hidden = at === last;
    ui.done.hidden = at !== last;
  }

  /**
   * Step to panel i. Focus stays on the button that moved it (Next can be pressed again and again), moves to the button
   * that takes the place of one that just went (Back on the first panel, Next on the last, Done before it), and
   * otherwise (an arrow key from the heading or a link of the old panel) to the new panel's heading.
   */
  function go(i, from) {
    const before = at;
    show(i);
    if (at === before) return;
    const primary = at === last ? ui.done : ui.next;
    if ((from === ui.back && at === 0) || (from === ui.next && at === last) || (from === ui.done && at !== last)) primary.focus();
    else if (from !== ui.back && from !== ui.next && from !== ui.done && from !== ui.skip) ui.headings[at].focus();
  }

  /** Open on the first panel, focus its heading; `from` gets focus back when it closes. */
  function open(from = null) {
    if (ui.dialog.open) return;
    opener = from;
    show(0);
    ui.dialog.showModal();
    ui.headings[0].focus();
  }

  ui.next.addEventListener('click', () => go(at + 1, ui.next));
  ui.back.addEventListener('click', () => go(at - 1, ui.back));
  ui.done.addEventListener('click', () => ui.dialog.close());
  ui.skip.addEventListener('click', () => ui.dialog.close());
  ui.dialog.addEventListener('keydown', (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      go(at + (e.key === 'ArrowRight' ? 1 : -1), e.target);
    }
  });
  ui.dialog.addEventListener('close', () => {
    const back = opener;
    opener = null;
    if (back) back.focus();
  });

  return {
    open,
    /** True while the dialog is open (app.js ignores its own keys then). */
    isOpen: () => ui.dialog.open === true,
    /** The panel shown (0-based). */
    at: () => at,
    /** On load: open on this browser's first visit, once the visit is remembered. True when it opened. */
    openOnFirstVisit() {
      if (!firstVisit(storage) || !rememberSeen(storage)) return false;
      open(null);
      return true;
    },
  };
}
