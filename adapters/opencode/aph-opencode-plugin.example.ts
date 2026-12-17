// OpenCode plugin example for APH (Agent Privacy Hooks)
// Copy to ~/.config/opencode/plugin/aph-guard.ts and verify on your OpenCode version.
import { spawnSync } from "node:child_process";

export const AphPrivacyPlugin = async () => {
  return {
    "tool.execute.before": async (input: any, output: any) => {
      const payload = JSON.stringify({
        agent: "opencode",
        event: "pre_tool_use",
        session_id: input?.sessionID ?? "opencode-session",
        tool: input?.tool ?? "",
        input: output?.args ?? {},
        workspace: process.cwd(),
      });

      const res = spawnSync("aph", ["check", "--agent", "opencode", "--format", "standard"], {
        input: payload,
        encoding: "utf-8",
      });

      if (res.error || res.status !== 0 || !res.stdout) {
        throw new Error("[APH fail-closed] APH policy engine unavailable or returned error");
      }

      const verdict = JSON.parse(res.stdout.trim());
      if (verdict.decision === "deny") {
        throw new Error(`[APH ${verdict.rule_id}] ${verdict.reason}`);
      }
      if (verdict.decision === "ask") {
        throw new Error(`[APH CONFIRM REQUIRED · ${verdict.rule_id}] ${verdict.reason}`);
      }
    },
  };
};
