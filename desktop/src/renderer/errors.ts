/** Drops Electron's "Error invoking remote method" wrapper, keeping the stable code. */
export function errorText(err: unknown): string {
  return String((err as Error)?.message ?? err)
    .replace(/^Error invoking remote method '[^']*': /, "")
    .replace(/^(\w*Error|Error): /, "");
}
