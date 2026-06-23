/**
 * Echidna Adapter
 *
 * Adapter that wraps the Echidna fuzzer to conform to the unified IAnalyzer interface.
 * Echidna is a Haskell-based smart contract fuzzer from Trail of Bits.
 *
 * Install: https://github.com/crytic/echidna
 *   pip install echidna  (via crytic-compile)
 *   or use Docker: ghcr.io/crytic/echidna/echidna
 */

import { dirname, join } from "node:path";
import { writeFile, unlink } from "node:fs/promises";
import { BaseAnalyzer } from "../IAnalyzer.js";
import type {
  AnalyzerInput,
  AnalyzerResult,
  AnalyzerCapabilities,
  AnalyzerAvailability,
  EchidnaOptions,
} from "../types.js";
import { checkToolAvailable, executeCommand } from "../../utils/executor.js";
import { Severity, type Finding } from "../../types/index.js";
import { logger } from "../../utils/logger.js";

// ============================================================================
// Echidna Adapter
// ============================================================================

export class EchidnaAdapter extends BaseAnalyzer<EchidnaOptions> {
  readonly id = "echidna" as const;
  readonly name = "Echidna Property Fuzzer";
  readonly description =
    "Trail of Bits fuzzer for Solidity property testing. Finds violations of " +
    "user-defined invariants and assertions through guided fuzzing.";

  readonly capabilities: AnalyzerCapabilities = {
    requiresExternalTool: true,
    externalToolName: "echidna",
    supportsSourceInput: false,
    supportsOptions: true,
    supportsParallel: false, // Echidna uses all available cores internally
    detectorCount: 0, // Finding count depends on properties defined
  };

  private cachedAvailability: AnalyzerAvailability | null = null;
  private availabilityCacheTime = 0;
  private static readonly CACHE_TTL = 60_000;

  async checkAvailability(): Promise<AnalyzerAvailability> {
    const now = Date.now();
    if (this.cachedAvailability && now - this.availabilityCacheTime < EchidnaAdapter.CACHE_TTL) {
      return this.cachedAvailability;
    }

    try {
      const result = await checkToolAvailable("echidna");

      this.cachedAvailability = {
        analyzerId: this.id,
        status: result.available ? "available" : "unavailable",
        message: result.available
          ? "Echidna is installed and ready"
          : "Echidna is not installed. Install from: https://github.com/crytic/echidna/releases " +
            "or via Docker: docker pull ghcr.io/crytic/echidna/echidna",
        version: result.version,
        toolPath: result.path,
      };
    } catch (error) {
      this.cachedAvailability = {
        analyzerId: this.id,
        status: "error",
        message: `Failed to check Echidna: ${error instanceof Error ? error.message : String(error)}`,
      };
    }

    this.availabilityCacheTime = now;
    return this.cachedAvailability;
  }

  getDefaultOptions(): EchidnaOptions {
    return {
      timeout: 300_000, // 5 minutes — fuzzing takes longer
      includeInformational: false,
      testLimit: 50_000,
      testMode: "property",
    };
  }

  protected async doAnalyze(
    input: AnalyzerInput,
    options: EchidnaOptions
  ): Promise<AnalyzerResult> {
    logger.info(`[EchidnaAdapter] Fuzzing ${input.contractPath}`);
    const warnings: string[] = [];
    const configPath = join(dirname(input.contractPath), ".echidna-mcp.yaml");

    // Write temporary Echidna config
    const config = buildEchidnaConfig(options);
    await writeFile(configPath, config, "utf-8");

    try {
      // Only pass --contract when an explicit name is given. Deriving it from the filename
      // (e.g. "solution" for solution.sol) makes echidna fail when the contract is named otherwise.
      const args = [input.contractPath, "--config", configPath, "--format", "json"];
      if (options.contractName) {
        args.splice(1, 0, "--contract", options.contractName);
      }

      const result = await executeCommand("echidna", args, {
        cwd: input.projectRoot,
        timeout: options.timeout,
      });

      // Echidna exits non-zero when violations are found — parse output regardless of exit code
      const output = result.stdout || result.stderr;
      const findings = parseEchidnaOutput(output, input.contractPath, warnings);

      if (result.exitCode !== 0 && findings.length === 0) {
        logger.warn(`[EchidnaAdapter] Non-zero exit (${result.exitCode}): ${result.stderr}`);
        warnings.push(
          "Echidna run failed. Ensure the contract compiles and has echidna_ prefixed property functions."
        );
        warnings.push(
          "Tip: Add properties like: function echidna_balanceNeverZero() public view returns (bool) { return totalSupply > 0; }"
        );
      }

      return {
        ...this.createSuccessResult(findings, { detectorCount: findings.length }, warnings),
        analyzerId: this.id,
        executionTime: 0,
        metadata: {
          detectorCount: findings.length,
          toolVersion: result.stderr?.match(/echidna (\d+\.\d+\.\d+)/)?.[1],
          testMode: options.testMode,
          testLimit: options.testLimit,
        },
        warnings,
      };
    } finally {
      await unlink(configPath).catch(() => {});
    }
  }
}

// ============================================================================
// Helpers
// ============================================================================

function buildEchidnaConfig(options: EchidnaOptions): string {
  return [
    `testLimit: ${options.testLimit ?? 50000}`,
    `testMode: "${options.testMode ?? "property"}"`,
    options.corpusDir ? `corpusDir: "${options.corpusDir}"` : "",
    options.solcVersion ? `solcVersion: "${options.solcVersion}"` : "",
    "coverage: true",
    "shrinkLimit: 5000",
  ]
    .filter(Boolean)
    .join("\n");
}

function parseEchidnaOutput(output: string, contractPath: string, warnings: string[]): Finding[] {
  const findings: Finding[] = [];

  const addFinding = (name: string): void => {
    const id = `echidna-${name}-violated`;
    if (findings.some((f) => f.id === id)) return;
    findings.push({
      id,
      title: `Property Violated: ${name}`,
      severity: Severity.HIGH,
      description:
        `Echidna found a call sequence that violates property "${name}". ` +
        "This indicates a real bug in the contract's invariants.",
      location: { file: contractPath, lines: [0, 0] },
      recommendation:
        "Review the failing property and the minimal reproducing call sequence Echidna reported, " +
        "then fix the logic that allows the invariant to be violated.",
      detector: "echidna",
      confidence: "high",
      references: ["https://github.com/crytic/echidna"],
    });
  };

  // `echidna --format json` prints a human-readable log BEFORE the JSON, so JSON.parse(stdout)
  // throws. Isolate the JSON (first { or [) and read its `tests` array. A broken property /
  // assertion is reported with status "solved" (or "failed"); a holding one is "passed".
  const jsonStart = output.search(/[[{]/);
  if (jsonStart >= 0) {
    try {
      const parsed = JSON.parse(output.slice(jsonStart));
      const tests: Array<Record<string, unknown>> = Array.isArray(parsed)
        ? parsed
        : Array.isArray((parsed as { tests?: unknown })?.tests)
          ? ((parsed as { tests: Array<Record<string, unknown>> }).tests)
          : [];
      for (const t of tests) {
        const st = String(t?.status ?? "").toLowerCase();
        if (st === "solved" || st === "failed" || t?.passed === false) {
          addFinding(String(t?.name ?? t?.testName ?? "property"));
        }
      }
    } catch {
      // fall through to text parsing
    }
  }

  // Text fallback (echidna 2.3.x): "echidna_x: failed!💥" or "Test echidna_x falsified!".
  if (findings.length === 0) {
    let m: RegExpExecArray | null;
    for (const re of [/(\w+):\s*failed!/gi, /Test\s+(\w+)\s+falsified/gi]) {
      while ((m = re.exec(output)) !== null) {
        const n = m[1];
        if (n) addFinding(n);
      }
    }
  }

  if (
    findings.length === 0 &&
    output.length > 0 &&
    !/(passed!|tests? passed|\bpassing\b)/i.test(output)
  ) {
    warnings.push("Could not parse Echidna output — check raw output for results");
  }

  return findings;
}
