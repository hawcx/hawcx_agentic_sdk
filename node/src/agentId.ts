/**
 * The single agentId gate: every Node sink that turns an agentId into a socket
 * path or pipe name must call this (SDK-01). Python parity: `_validate_safe_segment`.
 */
export function validateAgentId(agentId: unknown): string {
  if (
    typeof agentId !== "string" ||
    !/^[a-zA-Z0-9._-]{1,64}$/.test(agentId) ||
    agentId === "." ||
    agentId.includes("..")
  ) {
    throw new Error(
      `invalid agentId ${JSON.stringify(agentId)}: must match ^[a-zA-Z0-9._-]{1,64}$ without '..'`,
    );
  }
  return agentId;
}
