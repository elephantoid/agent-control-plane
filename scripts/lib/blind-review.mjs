// Blind second-pass reviewer input (routine step 4b in docs/connect-duet-muse.md).
// Whitelist, not blacklist: the reviewer gets the topic and raw material only, never the proposing agent's
// conclusion or the first worker's result. Field names follow agentClaim/taskContext in cloud/src/index.ts.
export function reviewerInput(task) {
  const args = task?.args ?? {};
  const handoff = task?.brief_origin === "agent_handoff";
  const proposer = handoff ? String(args.handoff_by ?? "") : null;
  return {
    topic: String(task?.title ?? ""),
    // owner/planner/system briefs are the assignment itself; an agent_handoff brief is the proposer's framing.
    work_order: handoff ? null : String(args.brief ?? ""),
    rules: String(task?.rules ?? ""),
    inputs: (Array.isArray(task?.inputs) ? task.inputs : [])
      // Fail closed: a handoff with no known proposer passes no inputs at all.
      .filter((x) => !handoff || (proposer !== "" && x?.from !== proposer))
      .map((x) => ({ step: x?.step ?? null, from: x?.from ?? null, result: x?.result ?? null })),
  };
}
