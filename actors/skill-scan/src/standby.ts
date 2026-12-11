// The platform wiring, apart from the process (main.ts): billing over the SDK's charging, the
// fail-closed gate (pricing and tenancy), and the Standby HTTP listener. It takes the parts of the
// Apify SDK's Actor it uses, so a test can drive it as the platform would without any network.
// The pattern is the Tankster mcp-readiness Actor's (src/standby.ts).
import type { RequestListener } from 'node:http';
import { apifyMeter, Billing, paidToolGate, type ChargingActor, type GateRefusal, type Log, type PricingInfo } from './billing.ts';
import { createRequestListener } from './http.ts';
import { createLimiter, rateLimitFor, type Limiter } from './limiter.ts';
import { skillScan, type ScanEnv } from './scan.ts';
import { createActorServer, type ScanFn } from './tools.ts';

/** The parts of the Apify SDK's `Actor` the Actor uses. */
export interface PlatformActor extends ChargingActor {
  isAtHome(): boolean;
  config: { get(key: string): unknown };
  getChargingManager(): { calculateMaxEventChargeCountWithinLimit(eventName: string): number; getPricingInfo(): PricingInfo };
  setStatusMessage(message: string): Promise<unknown>;
}

export interface Platform {
  billing: Billing;
  /** The gate for one caller (a Standby request's X-Apify-User-ID; undefined for a batch run). */
  gate: (callerUserId: string | undefined) => GateRefusal | undefined;
  /** Whether a misconfiguration alert was raised (main.ts then ends the run as failed). */
  alerted(): boolean;
}

export function createPlatform(actor: PlatformActor, log: Log): Platform {
  let alerted = false;
  // The status message is the creator's and the user's signal in Console; the log alone is not
  // enough (a single-tenant run belongs to the user's account).
  const alert = (message: string) => {
    alerted = true;
    log(message);
    actor.setStatusMessage(message).catch((error: unknown) => log('Could not set the status message', { error: error instanceof Error ? error.message : String(error) }));
  };
  const billing = new Billing(apifyMeter(actor), log);
  const runUserId = actor.config.get('userId');
  const gate = paidToolGate({
    isAtHome: actor.isAtHome(),
    pricing: () => actor.getChargingManager().getPricingInfo(),
    runUserId: typeof runUserId === 'string' && runUserId.length > 0 ? runUserId : undefined,
    alert,
  });
  return { billing, gate, alerted: () => alerted };
}

export interface Standby {
  listener: RequestListener;
  alerted(): boolean;
}

export function createStandby(options: { actor: PlatformActor; log: Log; scanEnv: ScanEnv; scan?: ScanFn; limiter?: Limiter }): Standby {
  const platform = createPlatform(options.actor, options.log);
  const scan: ScanFn = options.scan ?? ((url) => skillScan(url, options.scanEnv));
  // One limiter for the run: every request's server shares it. Its limit fits GitHub's allowance for
  // the access the run has: about ten scans an hour without a token, more with one.
  const limiter = options.limiter ?? createLimiter(rateLimitFor(options.scanEnv.githubToken !== undefined));
  const listener = createRequestListener((caller) => createActorServer(platform.billing, scan, () => platform.gate(caller), limiter));
  return { listener, alerted: platform.alerted };
}
