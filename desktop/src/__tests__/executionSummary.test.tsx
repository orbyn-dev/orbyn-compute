import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { ExecutionSummary, executionLabel } from "../components/ExecutionSummary";
import type { JobStatusResponse, ShardStatusView } from "../lib/types";

it("separates measured, reused and unknown work and shows partial coverage", () => {
  const job = { shards: [{ duration_ms: 1560 }, { cache_hit: true, duration_ms: 500 }, {}] } as JobStatusResponse;
  render(<ExecutionSummary jobs={[job, { shards: [] } as unknown as JobStatusResponse]} />);
  for (const text of ["Loaded jobs 1 / 2", "Worker time 1.6 s", "1 measured", "1 reused", "1 without timing"]) {
    expect(screen.getByText(text)).toBeTruthy();
  }
  expect(executionLabel(job.shards[1]!)).toBe("Reused");
  expect(executionLabel({ duration_ms: 0 } as ShardStatusView)).toBe("0 ms");
  expect(executionLabel(job.shards[2]!)).toBe("—");
});
