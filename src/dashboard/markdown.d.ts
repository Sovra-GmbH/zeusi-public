// Types of markdown.js (plain JS: it is served to the browser as is; tests import it).
export type MdNode = string | { t: string; c: MdNode[]; href?: string; target?: string };
export const TAGS: readonly string[];
export const MAX_INPUT: number;
export function safeUrl(url: unknown): string | null;
export function inline(text: unknown, depth?: number): MdNode[];
export function parse(text: unknown, depth?: number): MdNode[];
export function wikiTargets(tree: MdNode[]): string[];
