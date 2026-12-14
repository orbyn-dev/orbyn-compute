import type { CacheEcosystem, PresetCategory, WorkloadPresetView } from "./types";

export interface WorkloadPresetOption extends WorkloadPresetView {
  command: string;
  requiresGpu: boolean;
  minVramGib: number;
}

export const WORKLOAD_PRESETS: readonly WorkloadPresetOption[] = [
  {
    id: "rust-check",
    aliases: [],
    category: "build-test",
    title: "Rust Check",
    description:
      "Run `cargo check --workspace --all-targets` (plus optional `cargo clippy`) with warm Cargo/sccache caches.",
    command_template: "cargo check --workspace --all-targets",
    default_image: "rust:1.86-slim",
    recommended_shards: 1,
    supports_affected: true,
    cache_ecosystems: ["rust"],
    command: "cargo check --workspace --all-targets",
    requiresGpu: false,
    minVramGib: 0,
  },
  {
    id: "rust-test",
    aliases: ["cargo-nextest", "cargo-test"],
    category: "build-test",
    title: "Rust Test",
    description:
      "Run Rust tests via `cargo nextest run` (or `cargo test` fallback) with warm Cargo/sccache caches.",
    command_template: "cargo nextest run --partition count:{shard_index}/{shard_count}",
    default_image: "rust:1.86-slim",
    recommended_shards: 4,
    supports_affected: true,
    cache_ecosystems: ["rust"],
    command: "cargo nextest run",
    requiresGpu: false,
    minVramGib: 0,
  },
  {
    id: "web-check",
    aliases: [],
    category: "build-test",
    title: "Web Check",
    description:
      "Typecheck (`tsgo`/`tsc`) and lint (`eslint --cache`) JS/TS workspaces with warm Node caches.",
    command_template: "npx tsc --noEmit && npx eslint --cache .",
    default_image: "node:22-alpine",
    recommended_shards: 1,
    supports_affected: true,
    cache_ecosystems: ["node"],
    command: "npx tsc --noEmit",
    requiresGpu: false,
    minVramGib: 0,
  },
  {
    id: "web-test",
    aliases: ["node-vitest"],
    category: "build-test",
    title: "Web Test (Vitest)",
    description: "Run JavaScript/TypeScript unit tests sharded with Vitest in Node 22.",
    command_template: "npx vitest run --shard={shard_index}/{shard_count}",
    default_image: "node:22-alpine",
    recommended_shards: 4,
    supports_affected: true,
    cache_ecosystems: ["node"],
    command: "npx vitest run",
    requiresGpu: false,
    minVramGib: 0,
  },
  {
    id: "playwright-e2e",
    aliases: [],
    category: "build-test",
    title: "Playwright E2E",
    description:
      "Run browser end-to-end tests sharded with Playwright and cached browser binaries.",
    command_template: "npx playwright test --shard={shard_index}/{shard_count}",
    default_image: "mcr.microsoft.com/playwright:v1.50.0-noble",
    recommended_shards: 4,
    supports_affected: true,
    cache_ecosystems: ["node"],
    command: "npx playwright test",
    requiresGpu: false,
    minVramGib: 0,
  },
  {
    id: "python-test",
    aliases: ["python-pytest"],
    category: "build-test",
    title: "Python Test (Pytest)",
    description:
      "Run duration-balanced Python test suites via pytest (`uv`/`venv`/system) with warm uv/pip caches.",
    command_template: "pytest",
    default_image: "python:3.12-slim",
    recommended_shards: 4,
    supports_affected: true,
    cache_ecosystems: ["python"],
    command: "pytest",
    requiresGpu: false,
    minVramGib: 0,
  },
  {
    id: "go-test",
    aliases: [],
    category: "build-test",
    title: "Go Test",
    description: "Run Go package tests (`go test ./...`) with warm GOCACHE and GOMODCACHE mounts.",
    command_template: "go test ./...",
    default_image: "golang:1.24-bookworm",
    recommended_shards: 4,
    supports_affected: true,
    cache_ecosystems: ["go"],
    command: "go test ./...",
    requiresGpu: false,
    minVramGib: 0,
  },
  {
    id: "whisper-transcribe",
    aliases: [],
    category: "ai-batch",
    title: "Whisper",
    description: "Whisper audio transcription (GPU optional; 4 GiB VRAM recommended).",
    command_template: "sh -c 'whisper audio.wav --model small --output_dir out'",
    default_image: "python:3.12-slim",
    recommended_shards: 1,
    supports_affected: false,
    cache_ecosystems: ["python"],
    command: "whisper audio.wav --model small --output_dir out",
    requiresGpu: false,
    minVramGib: 4,
  },
  {
    id: "pytorch-cuda",
    aliases: [],
    category: "ai-batch",
    title: "PyTorch GPU",
    description: "PyTorch CUDA inference or evals requiring at least 8 GiB VRAM.",
    command_template:
      "python3 -c 'import torch; print(torch.cuda.is_available(), torch.cuda.device_count())'",
    default_image: "pytorch/pytorch:2.6.0-cuda12.4-cudnn9-runtime",
    recommended_shards: 1,
    supports_affected: false,
    cache_ecosystems: ["python"],
    command:
      'python3 -c "import torch; print(torch.cuda.is_available(), torch.cuda.device_count())"',
    requiresGpu: true,
    minVramGib: 8,
  },
  {
    id: "llama-cpp-batch",
    aliases: [],
    category: "ai-batch",
    title: "llama.cpp",
    description: "Quantized GGUF batch inference via llama.cpp CUDA (>= 8 GiB VRAM).",
    command_template: "llama-cli -m model.gguf -p Hello -n 128",
    default_image: "ghcr.io/ggml-org/llama.cpp:full-cuda",
    recommended_shards: 1,
    supports_affected: false,
    cache_ecosystems: ["cxx"],
    command: "llama-cli -m model.gguf -p Hello -n 128",
    requiresGpu: true,
    minVramGib: 8,
  },
];

const PRESET_HINTS_BY_ID = new Map(
  WORKLOAD_PRESETS.map((preset) => [
    preset.id,
    {
      command: preset.command,
      requiresGpu: preset.requiresGpu,
      minVramGib: preset.minVramGib,
    },
  ]),
);

/** Resolves a curated workload preset by canonical ID or legacy alias (case-insensitive). */
export function findWorkloadPreset(
  idOrAlias: string,
  presets: readonly WorkloadPresetOption[] = WORKLOAD_PRESETS,
): WorkloadPresetOption | undefined {
  const needle = idOrAlias.trim().toLowerCase();
  if (!needle) return undefined;
  return presets.find(
    (preset) =>
      preset.id.toLowerCase() === needle ||
      preset.aliases.some((alias) => alias.toLowerCase() === needle),
  );
}

/** Merges wire `WorkloadPresetView` entries from Tauri IPC with single-job execution defaults. */
export function mergeWorkloadPresetViews(
  views: readonly WorkloadPresetView[],
): WorkloadPresetOption[] {
  return views.map((view) => {
    const hints = PRESET_HINTS_BY_ID.get(view.id);
    return {
      ...view,
      command: hints?.command ?? view.command_template,
      requiresGpu: hints?.requiresGpu ?? false,
      minVramGib: hints?.minVramGib ?? 0,
    };
  });
}

export function presetCategoryLabel(category: PresetCategory): string {
  return category === "ai-batch" ? "AI Batch" : "Build & Test";
}

export function cacheEcosystemLabel(ecosystem: CacheEcosystem): string {
  switch (ecosystem) {
    case "rust":
      return "Rust (Cargo / sccache)";
    case "node":
      return "Node (npm / pnpm / Playwright)";
    case "python":
      return "Python (uv / pip / pytest)";
    case "go":
      return "Go (GOCACHE / GOMODCACHE)";
    case "cxx":
      return "C/C++ (ccache)";
    case "custom":
      return "Custom";
  }
}

export function toWorkloadPresetViews(): WorkloadPresetView[] {
  return WORKLOAD_PRESETS.map(
    ({
      id,
      aliases,
      category,
      title,
      description,
      command_template,
      default_image,
      recommended_shards,
      supports_affected,
      cache_ecosystems,
    }) => ({
      id,
      aliases: [...aliases],
      category,
      title,
      description,
      command_template,
      default_image,
      recommended_shards,
      supports_affected,
      cache_ecosystems: [...cache_ecosystems],
    }),
  );
}
