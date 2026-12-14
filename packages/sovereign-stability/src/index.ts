/**
 * Haven sovereign stability evaluator.
 *
 * Single pass over a fleet of [H, I, Q, Variance] records (H, I = integrity,
 * Q in [0, 1]; variance in [0, 1]) that reports an energy level, a stress
 * entropy, the correlation structure of H, I and Q, a phase and a verdict.
 *
 * Guarantees (each is pinned by tests):
 *  - Never throws on data. Bad data (wrong type, misaligned length, too many
 *    records, any invalid record, fewer than 2 records) returns
 *    verdict "INVALID_INPUT" with a reason code. Only invalid *options*
 *    (a configuration error) throw a RangeError. Options are read from the
 *    caller's own properties only, so a polluted Object.prototype cannot
 *    change them.
 *  - Fails closed. "STABLE" is returned only when the energy is below the
 *    ceiling AND the correlation structure was judged and found OK. Zero
 *    total stress weight is "NO_SIGNAL", never calm.
 *  - Every number in a report is finite. If a computation ever produced a
 *    non-finite value, the report is "INVALID_INPUT" / NON_FINITE_RESULT.
 *  - Every non-STABLE verdict lists why, in `reasons`; things worth a look
 *    that do not change the verdict are in `warnings`.
 *  - Deterministic: the same buffer and options give the same report, apart
 *    from `timestamp` (inject `now` to fix that too).
 */

export const EVALUATOR_VERSION = "2.3.0";

export const BASE_ENERGY_SCALE = 100_000_000;      // 1e8 scale factor for variance in [0, 1]
export const TURBULENT_BOUND = 150_000_000;        // 1.5e8: elevated stress / localized shock
export const SOVEREIGN_BOUND = 500_000_000;        // 5.0e8: supercritical energy ceiling
export const STRUCTURE_FLOOR = 0.01;               // Minimum normalized correlation determinant
export const DEFAULT_CHAOS_LAMBDA = 0.5;
export const MAX_CHAOS_LAMBDA = 1_000;
export const PEAK_W_BOUND = 5;                     // Worst single record, e.g. variance 0.4 at integrity 1
export const MIN_STRUCTURE_SAMPLES = 30;           // Below this, correlation structure is not judged
export const DEFAULT_MAX_RECORDS = 5_000_000;
const EPS = 1e-12;

export type SovereignPhase = "LAMINAR" | "TURBULENT" | "SUPERCRITICAL" | "NO_SIGNAL" | "INVALID";
export type SovereignVerdict = "STABLE" | "UNSTABLE" | "INVALID_INPUT";
export type StructureStatus = "OK" | "DEGENERATE" | "INSUFFICIENT_DATA";
export type Column = "H" | "I" | "Q";

/** Why a verdict is not STABLE. */
export type ReasonCode =
  | "BAD_BUFFER"            // not a Float64Array
  | "MISALIGNED_BUFFER"     // length not a multiple of the stride
  | "TOO_MANY_RECORDS"      // above options.maxRecords
  | "TOO_FEW_RECORDS"       // fewer than 2 valid records
  | "INVALID_RECORDS"       // at least one record outside its domain
  | "NON_FINITE_RESULT"     // a computed value was not finite (should not happen)
  | "NO_SIGNAL"             // total stress weight is zero
  | "ENERGY_SUPERCRITICAL"  // weightedV at or above SOVEREIGN_BOUND
  | "STRUCTURE_DEGENERATE"  // correlation determinant at or below STRUCTURE_FLOOR
  | "STRUCTURE_CONSTANT"    // H, I and Q all constant: identical / replayed records
  | "STRUCTURE_UNJUDGED";   // fewer than minStructureSamples records, or two of H, I, Q constant

/** Worth a look, but does not change the verdict. */
export type WarningCode =
  | "ENERGY_TURBULENT"      // weightedV above TURBULENT_BOUND
  | "PEAK_RECORD"           // one record's stress weight above PEAK_W_BOUND
  | "CONSTANT_COLUMN";      // some (not all) of H, I, Q constant

export interface CorrelationTensor {
  covHH: number; covHI: number; covHQ: number;
  covIH: number; covII: number; covIQ: number;
  covQH: number; covQI: number; covQQ: number;
}

export interface EvaluatorOptions {
  /** Numbers per record; the first four are H, I, Q, variance. Default 4. */
  stride?: number;
  /** Weight of stress and entropy in weightedV, in [0, MAX_CHAOS_LAMBDA]. Default 0.5. */
  chaosLambda?: number;
  /** Records needed before structure is judged. Default 30, minimum 2. */
  minStructureSamples?: number;
  /**
   * Allow STABLE when structure could not be judged (too few records).
   * Default false: unjudged structure is not treated as safe.
   */
  allowStableWithoutStructure?: boolean;
  /** Refuse larger inputs (bounds CPU per call). Default 5,000,000. */
  maxRecords?: number;
  /** Clock for the report timestamp. Default: new Date(). */
  now?: () => Date;
}

export interface SovereignReportHaven {
  evaluatorVersion: string;
  timestamp: string;
  validRecords: number;
  invalidRecords: number;
  baseV: number;
  weightedV: number;
  entropy: number;
  severity: number;
  maxW: number;
  structuralDet: number;
  corrDet: number;
  structureStatus: StructureStatus;
  constantColumns: Column[];
  tensor: CorrelationTensor;
  energyBufferPercent: number;
  phase: SovereignPhase;
  verdict: SovereignVerdict;
  reasons: ReasonCode[];
  warnings: WarningCode[];
  params: Required<Omit<EvaluatorOptions, "now">>;
}

// %TypedArray% intrinsics, captured once at load. They work on any real typed
// array, including subclasses (whose own `length` getter could throw or lie)
// and arrays from another realm, and they refuse a Proxy, which has no
// [[TypedArrayName]] slot and would make `buffer.length` throw.
const TypedArrayProto = Object.getPrototypeOf(Float64Array.prototype) as object;
const typedArrayTag = Object.getOwnPropertyDescriptor(TypedArrayProto, Symbol.toStringTag)!.get! as (this: unknown) => unknown;
const typedArrayLength = Object.getOwnPropertyDescriptor(TypedArrayProto, "length")!.get! as (this: unknown) => number;

/** The record-buffer length, or undefined when `b` is not a real Float64Array. Never throws. */
function float64Length(b: unknown): number | undefined {
  try {
    return typedArrayTag.call(b) === "Float64Array" ? typedArrayLength.call(b) : undefined;
  } catch {
    return undefined;
  }
}

const EMPTY_TENSOR: CorrelationTensor = Object.freeze({
  covHH: 0, covHI: 0, covHQ: 0,
  covIH: 0, covII: 0, covIQ: 0,
  covQH: 0, covQI: 0, covQQ: 0,
});

/**
 * Read one option from the caller's own properties. Inherited values are
 * ignored on purpose: with `o.stride` a polluted Object.prototype (for example
 * `allowStableWithoutStructure = true` or `chaosLambda = 0`) would silently
 * change the evaluation. Each property is read exactly once.
 */
function own(o: object, key: keyof EvaluatorOptions): unknown {
  return Object.hasOwn(o, key) ? (o as Record<string, unknown>)[key] : undefined;
}

function resolveOptions(o: EvaluatorOptions): Required<Omit<EvaluatorOptions, "now">> & { now: () => Date } {
  if (o === null || typeof o !== "object" || Array.isArray(o)) {
    throw new RangeError("options must be a plain object");
  }
  const proto = Object.getPrototypeOf(o);
  if (proto !== Object.prototype && proto !== null) {
    throw new RangeError("options must be a plain object (no class instance or inherited values)");
  }
  const stride = (own(o, "stride") ?? 4) as number;
  const chaosLambda = (own(o, "chaosLambda") ?? DEFAULT_CHAOS_LAMBDA) as number;
  const minStructureSamples = (own(o, "minStructureSamples") ?? MIN_STRUCTURE_SAMPLES) as number;
  const maxRecords = (own(o, "maxRecords") ?? DEFAULT_MAX_RECORDS) as number;
  const allowStableWithoutStructure = (own(o, "allowStableWithoutStructure") ?? false) as boolean;
  if (!Number.isInteger(stride) || stride < 4) {
    throw new RangeError("stride must be an integer >= 4");
  }
  if (!Number.isFinite(chaosLambda) || chaosLambda < 0 || chaosLambda > MAX_CHAOS_LAMBDA) {
    throw new RangeError(`chaosLambda must be a finite number in [0, ${MAX_CHAOS_LAMBDA}]`);
  }
  if (!Number.isInteger(minStructureSamples) || minStructureSamples < 2) {
    throw new RangeError("minStructureSamples must be an integer >= 2");
  }
  if (!Number.isInteger(maxRecords) || maxRecords < 2) {
    throw new RangeError("maxRecords must be an integer >= 2");
  }
  if (typeof allowStableWithoutStructure !== "boolean") {
    throw new RangeError("allowStableWithoutStructure must be a boolean");
  }
  const now = (own(o, "now") ?? (() => new Date())) as () => Date;
  if (typeof now !== "function") throw new RangeError("now must be a function returning a Date");
  return { stride, chaosLambda, minStructureSamples, maxRecords, allowStableWithoutStructure, now };
}

/**
 * Evaluate a fleet. `buffer` holds records back to back, `stride` numbers each.
 * Throws only for invalid options; never for data.
 */
export function evaluateStability(
  buffer: Float64Array,
  options: EvaluatorOptions = {}
): SovereignReportHaven {
  const { now, ...params } = resolveOptions(options);
  const { stride, chaosLambda, minStructureSamples, maxRecords, allowStableWithoutStructure } = params;

  const invalid = (reason: ReasonCode, validRecords = 0, invalidRecords = 0, maxW = 0): SovereignReportHaven => ({
    evaluatorVersion: EVALUATOR_VERSION,
    timestamp: stamp(now),
    validRecords,
    invalidRecords,
    baseV: 0,
    weightedV: 0,
    entropy: 0,
    severity: 0,
    maxW: Number.isFinite(maxW) ? maxW : 0,
    structuralDet: 0,
    corrDet: 0,
    structureStatus: "INSUFFICIENT_DATA",
    constantColumns: [],
    tensor: { ...EMPTY_TENSOR },
    energyBufferPercent: 0,
    phase: "INVALID",
    verdict: "INVALID_INPUT",
    reasons: [reason],
    warnings: [],
    params,
  });

  const length = float64Length(buffer);
  if (length === undefined) return invalid("BAD_BUFFER");
  if (length % stride !== 0) return invalid("MISALIGNED_BUFFER");
  const totalRecords = length / stride;
  if (totalRecords > maxRecords) return invalid("TOO_MANY_RECORDS");

  let validRecords = 0;
  let invalidRecords = 0;

  let hasAnchor = false;
  let h0 = 0, i0 = 0, q0 = 0;

  let sumVariance = 0;
  let W = 0;
  let S = 0;
  let maxW = 0;

  let sH = 0, sI = 0, sQ = 0;
  let sHH = 0, sHI = 0, sHQ = 0;
  let sII = 0, sIQ = 0, sQQ = 0;

  for (let i = 0; i < length; i += stride) {
    const h = buffer[i];
    const integrity = buffer[i + 1];
    const q = buffer[i + 2];
    const variance = buffer[i + 3];

    // NaN fails every comparison below, so `!(x >= 0 && x <= 1)` also rejects
    // NaN; Infinity is out of range. Variance is bounded to [0, 1] like the
    // others, which also keeps every sum finite.
    if (
      !(h >= 0 && h <= 1) ||
      !(integrity >= 0 && integrity <= 1) ||
      !(q >= 0 && q <= 1) ||
      !(variance >= 0 && variance <= 1)
    ) {
      invalidRecords++;
      continue;
    }

    if (!hasAnchor) {
      h0 = h;
      i0 = integrity;
      q0 = q;
      hasAnchor = true;
    }

    validRecords++;
    sumVariance += variance;

    const w = 10 * variance + (1 - integrity);   // in [0, 11]
    if (w > maxW) maxW = w;
    if (w > 0) {
      W += w;
      S += w * Math.log(w);
    }

    const dH = h - h0;
    const dI = integrity - i0;
    const dQ = q - q0;

    sH += dH;
    sI += dI;
    sQ += dQ;

    sHH += dH * dH;
    sHI += dH * dI;
    sHQ += dH * dQ;
    sII += dI * dI;
    sIQ += dI * dQ;
    sQQ += dQ * dQ;
  }

  if (invalidRecords > 0) return invalid("INVALID_RECORDS", validRecords, invalidRecords, maxW);
  if (validRecords < 2) return invalid("TOO_FEW_RECORDS", validRecords, invalidRecords, maxW);

  const invN = 1 / validRecords;

  const baseV = (sumVariance * invN) * BASE_ENERGY_SCALE;
  const severity = W * invN;

  const mH = sH * invN;
  const mI = sI * invN;
  const mQ = sQ * invN;

  const covHH = Math.max(0, sHH * invN - mH * mH);
  const covHI = sHI * invN - mH * mI;
  const covHQ = sHQ * invN - mH * mQ;
  const covII = Math.max(0, sII * invN - mI * mI);
  const covIQ = sIQ * invN - mI * mQ;
  const covQQ = Math.max(0, sQQ * invN - mQ * mQ);

  const tensor: CorrelationTensor = {
    covHH, covHI, covHQ,
    covIH: covHI, covII, covIQ,
    covQH: covHQ, covQI: covIQ, covQQ,
  };

  const rawDet =
    covHH * (covII * covQQ - covIQ * covIQ) -
    covHI * (covHI * covQQ - covHQ * covIQ) +
    covHQ * (covHI * covIQ - covII * covHQ);
  const structuralDet = Math.max(0, rawDet);

  const r = (c: number, a: number, b: number) =>
    a > EPS && b > EPS ? Math.max(-1, Math.min(1, c / Math.sqrt(a * b))) : 0;
  const rHI = r(covHI, covHH, covII);
  const rHQ = r(covHQ, covHH, covQQ);
  const rIQ = r(covIQ, covII, covQQ);
  const corrDet = Math.max(0, Math.min(1,
    1 - rHI * rHI - rHQ * rHQ - rIQ * rIQ + 2 * rHI * rHQ * rIQ
  ));

  // A constant column has no correlation at all, which the formula above reads
  // as r = 0 ("perfectly independent"). All three constant means identical
  // records: the most degenerate structure there is, judged at any sample size.
  const constantColumns: Column[] = [];
  if (covHH <= EPS) constantColumns.push("H");
  if (covII <= EPS) constantColumns.push("I");
  if (covQQ <= EPS) constantColumns.push("Q");
  const allConstant = constantColumns.length === 3;

  const structureStatus = judgeStructure(corrDet, constantColumns.length, validRecords, minStructureSamples);

  const reasons: ReasonCode[] = [];
  const warnings: WarningCode[] = [];
  if (allConstant) reasons.push("STRUCTURE_CONSTANT");
  else if (constantColumns.length > 0) warnings.push("CONSTANT_COLUMN");
  if (structureStatus === "DEGENERATE" && !allConstant) reasons.push("STRUCTURE_DEGENERATE");
  if (structureStatus === "INSUFFICIENT_DATA" && !allowStableWithoutStructure) reasons.push("STRUCTURE_UNJUDGED");

  let entropy = 0;
  let weightedV = 0;
  let phase: SovereignPhase;
  let energyBufferPercent = 0;

  if (W === 0) {
    // No usable stress signal: fail closed rather than assume calm.
    reasons.push("NO_SIGNAL");
    phase = "NO_SIGNAL";
  } else {
    const rawNorm = (Math.log(W) - S / W) / Math.log(validRecords);
    entropy = Math.max(0, Math.min(1, rawNorm));
    weightedV = baseV * (1 + chaosLambda * severity * (1 + entropy));
    energyBufferPercent = ((SOVEREIGN_BOUND - weightedV) / SOVEREIGN_BOUND) * 100;
    if (!(weightedV < SOVEREIGN_BOUND)) {
      reasons.push("ENERGY_SUPERCRITICAL");
      phase = "SUPERCRITICAL";
    } else if (weightedV > TURBULENT_BOUND || maxW > PEAK_W_BOUND) {
      phase = "TURBULENT";
    } else {
      phase = "LAMINAR";
    }
    if (weightedV > TURBULENT_BOUND && weightedV < SOVEREIGN_BOUND) warnings.push("ENERGY_TURBULENT");
    if (maxW > PEAK_W_BOUND) warnings.push("PEAK_RECORD");
  }

  const report: SovereignReportHaven = {
    evaluatorVersion: EVALUATOR_VERSION,
    timestamp: stamp(now),
    validRecords,
    invalidRecords,
    baseV: W === 0 ? 0 : baseV,
    weightedV,
    entropy,
    severity: W === 0 ? 0 : severity,
    maxW: W === 0 ? 0 : maxW,
    structuralDet,
    corrDet,
    structureStatus,
    constantColumns,
    tensor,
    energyBufferPercent,
    phase,
    verdict: reasons.length === 0 ? "STABLE" : "UNSTABLE",
    reasons,
    warnings,
    params,
  };

  // Last line of defence: no NaN or Infinity ever leaves this function.
  if (!allFinite(report)) {
    return invalid("NON_FINITE_RESULT", validRecords, invalidRecords, maxW);
  }
  return report;
}

/**
 * Structure verdict from the normalized correlation determinant.
 *
 * - All three of H, I, Q constant: identical or replayed records, DEGENERATE
 *   at any sample size.
 * - Too few records: INSUFFICIENT_DATA.
 * - Two constant columns: only one column varies, so there is no pair left to
 *   correlate and corrDet = 1 says nothing. INSUFFICIENT_DATA (unjudged), not
 *   OK; without allowStableWithoutStructure the fleet cannot be STABLE.
 * - Otherwise OK only when corrDet is strictly above STRUCTURE_FLOOR; at or
 *   below it is DEGENERATE.
 *
 * Exported for tests.
 */
export function judgeStructure(
  corrDet: number,
  constantColumnCount: number,
  validRecords: number,
  minStructureSamples: number
): StructureStatus {
  if (constantColumnCount >= 3) return "DEGENERATE";
  if (validRecords < minStructureSamples) return "INSUFFICIENT_DATA";
  if (constantColumnCount === 2) return "INSUFFICIENT_DATA";
  return corrDet > STRUCTURE_FLOOR ? "OK" : "DEGENERATE";
}

/**
 * v1-compatible entry point (positional stride and chaosLambda). Same
 * behaviour as evaluateStability with default options.
 */
export function evaluateSovereignStability_Haven(
  buffer: Float64Array,
  stride = 4,
  chaosLambda = DEFAULT_CHAOS_LAMBDA
): SovereignReportHaven {
  return evaluateStability(buffer, { stride, chaosLambda });
}

function stamp(now: () => Date): string {
  try {
    // The intrinsic works for a Date from another realm or a subclass; it throws
    // (caught below) for a non-Date and for an invalid Date.
    return Date.prototype.toISOString.call(now());
  } catch {
    return new Date(0).toISOString();
  }
}

function allFinite(r: SovereignReportHaven): boolean {
  const nums = [r.baseV, r.weightedV, r.entropy, r.severity, r.maxW, r.structuralDet,
    r.corrDet, r.energyBufferPercent, ...Object.values(r.tensor)];
  return nums.every(Number.isFinite);
}

// Names used by the other implementation, kept as aliases so code written
// against either version compiles.
export const DEFAULT_STRIDE = 4;
export const DEFAULT_MIN_STRUCTURE_SAMPLES = MIN_STRUCTURE_SAMPLES;
export type EvaluateOptions = EvaluatorOptions;
export type StabilityReport = SovereignReportHaven;
export type ChannelName = Column;
export type NormalizedParams = SovereignReportHaven["params"];
