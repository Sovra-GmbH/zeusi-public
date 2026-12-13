// Types of the parts of sky.js the tests import (plain JS: it is served to the browser as is).
export const SCOPE_RGB: Readonly<Record<string, readonly [number, number, number]>>;
export const SCOPE_NAMES: Readonly<Record<string, string>>;
export const OTHER_SCOPE_NAME: string;
export function rgbOf(scope: string): readonly [number, number, number];
export function scopeName(scope: string): string;
